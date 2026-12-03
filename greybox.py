"""Opt-in authenticated greybox session: inventory, plan, gated execution.

This module is the only part of the harness that talks to a target. It is not
imported by the offline core, it defaults to a dry run, and every request is
checked against the engagement's scope and method policy before it is sent.

Flow: config + credentials from environment -> login -> inventory (HAR, OpenAPI,
HTML, route manifest) -> plan (read checks plus CRUD sequences) -> execution with
observations stored sanitized -> operator classifies into the coverage ledger.

The agent never decides that a surface is clean: every executed request is
recorded as `needs_follow_up` in the coverage ledger and becomes evidence only
when an operator creates an evidence row from the observation.
"""
import argparse
import json
import os
import re
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path

from core import ident, nonempty, now, require
from coverage_ledger import CoverageStore

SCHEMA = """
CREATE TABLE IF NOT EXISTS greybox_endpoints(
    seq INTEGER PRIMARY KEY,
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    source TEXT NOT NULL,
    fields TEXT NOT NULL DEFAULT '[]',
    UNIQUE(method, url)
);
CREATE TABLE IF NOT EXISTS greybox_observations(
    id TEXT PRIMARY KEY,
    review TEXT NOT NULL REFERENCES reviews(id),
    sequence TEXT NOT NULL DEFAULT '',
    step TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    request TEXT NOT NULL,
    response TEXT NOT NULL,
    status INTEGER,
    captured TEXT NOT NULL DEFAULT '',
    created TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS greybox_obs_review ON greybox_observations(review, id);
"""

MAX_BODY = 8192
HTTP_METHODS = ('get', 'post', 'put', 'patch', 'delete', 'head', 'options')
SECRET_HEADERS = {'authorization', 'cookie', 'set-cookie', 'x-api-key', 'x-csrf-token',
                  'proxy-authorization', 'x-auth-token'}
READ_METHODS = {'GET', 'HEAD', 'OPTIONS'}
RISK_BY_METHOD = {
    'GET': 'information-disclosure',
    'POST': 'input-validation',
    'PUT': 'input-validation',
    'PATCH': 'input-validation',
    'DELETE': 'access-control',
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


# ---------------------------------------------------------------- scope

def label_parts(label):
    raw = label if '://' in label else '//' + label
    parts = urllib.parse.urlsplit(raw)
    return (parts.hostname or '').casefold(), (parts.path or '').rstrip('/')


class Scope:
    """Exact host allow-list plus optional path prefixes. Not a DNS firewall."""

    def __init__(self, hosts, schemes, prefixes=()):
        self.hosts = {host.casefold() for host in hosts if host}
        self.schemes = {scheme.lower() for scheme in schemes}
        self.prefixes = tuple(prefix.rstrip('/') for prefix in prefixes if prefix not in (None, ''))
        require(self.hosts and self.schemes, 'scope requires at least one host and scheme')

    @classmethod
    def from_config(cls, config, meta):
        base = urllib.parse.urlsplit(config['base_url'])
        hosts = list(config.get('hosts') or [])
        if not hosts:
            hosts = [label_parts(label)[0] for label in meta['scope']]
        schemes = config.get('allow_schemes') or [base.scheme]
        prefixes = list(config.get('path_prefixes') or [''])
        return cls(hosts, schemes, prefixes)

    def check(self, url):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme.lower() not in self.schemes:
            raise ValueError(f'scheme not allowed: {parts.scheme or "(none)"}')
        if parts.username or parts.password:
            raise ValueError('URL must not carry credentials')
        host = (parts.hostname or '').casefold()
        if host not in self.hosts:
            raise ValueError(f'host outside engagement scope: {host or "(none)"}')
        path = parts.path or '/'
        if self.prefixes and not any(path == prefix or path.startswith(prefix + '/')
                                     for prefix in self.prefixes):
            raise ValueError(f'path outside engagement scope: {path}')
        netloc = host if parts.port is None else f'{host}:{parts.port}'
        return urllib.parse.urlunsplit(
            (parts.scheme.lower(), netloc, parts.path or '/', parts.query, ''))


# ---------------------------------------------------------------- inventory

def normalize_url(url):
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.urlencode(sorted(urllib.parse.parse_qsl(parts.query, keep_blank_values=True)))
    return urllib.parse.urlunsplit(
        (parts.scheme.lower(), parts.netloc.casefold(), parts.path or '/', query, ''))


def endpoint(method, url, source, fields=()):
    return dict(method=method.upper(), url=normalize_url(url), source=source,
                fields=sorted({field for field in fields if field}))


def endpoints_from_har(document):
    out = []
    for entry in document.get('log', {}).get('entries', []):
        request = entry.get('request') or {}
        url = request.get('url')
        if not url:
            continue
        fields = [item.get('name') for item in request.get('queryString') or []]
        post = request.get('postData') or {}
        fields += [item.get('name') for item in post.get('params') or []]
        out.append(endpoint(request.get('method', 'GET'), url, 'har', fields))
    return out


def endpoints_from_openapi(document):
    out, base = [], ''
    servers = document.get('servers') or []
    if servers and servers[0].get('url'):
        base = servers[0]['url'].rstrip('/')
    for path, operations in (document.get('paths') or {}).items():
        shared = operations.get('parameters') or []
        for method in HTTP_METHODS:
            operation = operations.get(method)
            if not isinstance(operation, dict):
                continue
            fields = [param.get('name') for param in shared + (operation.get('parameters') or [])
                      if isinstance(param, dict) and param.get('in') in ('query', 'formData')]
            body = operation.get('requestBody') or {}
            for media in (body.get('content') or {}).values():
                schema = (media or {}).get('schema') or {}
                fields += list((schema.get('properties') or {}))
            out.append(endpoint(method, base + path, 'openapi', fields))
    return out


INPUT_RE = re.compile(r'<input\b[^>]*>', re.I | re.S)
ATTR_RE = re.compile(r'(\w+)\s*=\s*["\']([^"\']*)["\']', re.S)


def _attrs(tag):
    return {name.lower(): value for name, value in ATTR_RE.findall(tag)}


def endpoints_from_html(base, text, source='html'):
    out = []
    for href in re.findall(r'<a\b[^>]*href\s*=\s*["\']([^"\']+)["\']', text, re.I):
        url = urllib.parse.urljoin(base, href)
        if urllib.parse.urlsplit(url).scheme in ('http', 'https'):
            out.append(endpoint('GET', url, source))
    for form in re.findall(r'<form\b(.*?)</form>', text, re.I | re.S):
        opening = re.match(r'[^>]*>', form)
        tag = _attrs(opening.group(0) if opening else form)
        action = urllib.parse.urljoin(base, tag.get('action') or base)
        fields = [_attrs(input_tag).get('name') for input_tag in INPUT_RE.findall(form)]
        out.append(endpoint((tag.get('method') or 'GET').upper(), action, source,
                            [field for field in fields if field]))
    return out


def endpoints_from_routes(base, text):
    out = []
    try:
        data = json.loads(text)
        routes = data if isinstance(data, list) else data.get('routes') or []
    except ValueError:
        routes = [line.strip() for line in text.splitlines()]
    for route in routes:
        if not isinstance(route, str) or not route or route.startswith('#'):
            continue
        url = urllib.parse.urljoin(base, route)
        if urllib.parse.urlsplit(url).scheme in ('http', 'https'):
            out.append(endpoint('GET', url, 'routes'))
    return out


def partition_scope(items, scope):
    """Split an inventory into in-scope endpoints and refused ones (third-party hosts)."""
    accepted, rejected = [], []
    for item in items:
        try:
            scope.check(item['url'])
            accepted.append(item)
        except ValueError as error:
            rejected.append(dict(url=item['url'], reason=str(error)))
    return accepted, rejected


def merge_endpoints(*groups):
    merged = {}
    for group in groups:
        for item in group:
            key = (item['method'], item['url'])
            if key in merged:
                merged[key]['fields'] = sorted(set(merged[key]['fields']) | set(item['fields']))
                continue
            merged[key] = item
    return sorted(merged.values(), key=lambda item: (item['url'], item['method']))


# ---------------------------------------------------------------- plan

ID_SEGMENT = re.compile(r'(\{[^}/]+\}|:\w+|\d+|[0-9a-f]{8}-[0-9a-f-]{27,}|[0-9a-f]{16,})', re.I)


def _segments(url):
    return [segment for segment in urllib.parse.urlsplit(url).path.split('/') if segment]


def family_of(item):
    segments = _segments(item['url'])
    if len(segments) < 2 or not ID_SEGMENT.fullmatch(segments[-1]):
        return None
    parts = urllib.parse.urlsplit(item['url'])
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, '/' + '/'.join(segments[:-1]), '', ''))


def _write_payload(config, item, marker, step):
    template = config.get('write_payload')
    if template:
        return json.loads(json.dumps(template).replace('{marker}', marker))
    fields = item.get('fields') or ['name']
    return {field: f'{marker}-{step}' for field in fields[:3]}


def build_plan(endpoints, config, review):
    marker = (config.get('safe_marker') or 'hxgrey') + '-' + ident('m')[-6:]
    items, sequences = [], {}

    def add(sequence, step, item, risk_area, priority, payload=None, capture=None,
            depends_on=None, cleanup=False):
        entry = dict(id=ident('IT'), sequence=sequence, step=step, kind='crud' if sequence else 'surface',
                     method=item['method'], url=item['url'], risk_area=risk_area,
                     priority=priority, requires_write=item['method'] not in READ_METHODS,
                     cleanup=cleanup, depends_on=depends_on, payload=payload, capture=capture)
        items.append(entry)
        return entry

    families = {}
    singles = []
    for item in endpoints:
        family = family_of(item)
        if family is None and item['method'] == 'POST':
            family = normalize_url(item['url'])
        if family is None:
            singles.append(item)
        else:
            families.setdefault(family, []).append(item)

    for family, members in sorted(families.items()):
        relative = {}
        for item in members:
            last = _segments(item['url'])[-1] if _segments(item['url']) else ''
            is_item = bool(ID_SEGMENT.fullmatch(last))
            if is_item:
                relative[item['method']] = item
            elif item['method'] == 'POST':
                relative['POST'] = item
        if 'POST' not in relative or 'GET' not in relative:
            singles.extend(members)
            continue
        sequence = ident('SQ')
        sequences[sequence] = {'base': family, 'marker': marker}
        create = add(sequence, 'create', relative['POST'], 'input-validation', 80,
                     payload=_write_payload(config, relative['POST'], marker, 'create'),
                     capture={'from': 'location'})
        read = add(sequence, 'read', relative['GET'], 'object-level-authorization', 70,
                   depends_on=create['id'])
        base = read['id']
        previous = read['id']
        for verb, step in (('PUT', 'update'), ('PATCH', 'update')):
            if verb in relative:
                update = add(sequence, step, relative[verb], 'access-control', 60,
                             payload=_write_payload(config, relative[verb], marker, 'update'),
                             depends_on=previous)
                previous = update['id']
        if 'DELETE' in relative:
            add(sequence, 'delete', relative['DELETE'], 'access-control', 50,
                depends_on=base, cleanup=True)
        for item in members:
            if item['method'] == 'DELETE' and item is not relative.get('DELETE'):
                singles.append(item)

    seen = set()
    for item in singles:
        key = (item['method'], item['url'])
        if key in seen:
            continue
        seen.add(key)
        add('', 'surface', item, RISK_BY_METHOD.get(item['method'], 'input-validation'),
            40 if item['method'] in READ_METHODS else 30,
            payload=None if item['method'] in READ_METHODS
            else _write_payload(config, item, marker, 'write'))

    items.sort(key=lambda entry: (-entry['priority'], entry['sequence'], entry['step']))
    return dict(review=review, marker=marker, items=items,
                sequences=[dict(id=key, **value) for key, value in sequences.items()],
                counts={'items': len(items),
                        'reads': sum(not entry['requires_write'] for entry in items),
                        'writes': sum(entry['requires_write'] for entry in items),
                        'sequences': len(sequences)},
                notice='Writes stay blocked unless the method policy, --allow-writes and --apply all agree.')


# ---------------------------------------------------------------- transport

def sanitize_headers(headers, patterns=()):
    cleaned = {}
    for name, value in (headers or {}).items():
        lowered = name.lower()
        if lowered in SECRET_HEADERS:
            cleaned[name] = '<redacted>'
            continue
        for pattern in patterns:
            value = re.sub(pattern, '<redacted>', str(value))
        cleaned[name] = value
    return cleaned


def sanitize_body(text, patterns=()):
    for pattern in patterns:
        text = re.sub(pattern, '<redacted>', text)
    return text


class Fetcher:
    """Same-origin HTTP with cookie jar, no automatic redirects, manual scope checks."""

    def __init__(self, scope, config, send=None, timeout=20):
        self.scope = scope
        self.timeout = timeout
        self.headers = dict(config.get('headers') or {})
        self.patterns = list(config.get('redact_patterns') or [])
        self.jar = CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar), NoRedirect())
        self.send = send or self._send

    def _send(self, method, url, headers, body):
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                return dict(status=response.status, headers=dict(response.headers),
                            body=response.read(MAX_BODY + 1)[:MAX_BODY])
        except urllib.error.HTTPError as error:
            return dict(status=error.code, headers=dict(error.headers or {}),
                        body=error.read(MAX_BODY + 1)[:MAX_BODY])

    def request(self, method, url, data=None, headers=None, follow=5):
        for _ in range(follow + 1):
            url = self.scope.check(url)
            merged = dict(self.headers, **(headers or {}))
            body = data if isinstance(data, bytes) or data is None else data.encode('utf-8')
            response = self.send(method.upper(), url, merged, body)
            location = next((value for name, value in response['headers'].items()
                             if name.lower() == 'location'), None)
            if response['status'] in (301, 302, 303, 307, 308) and location:
                url = urllib.parse.urljoin(url, location)
                method = 'GET' if response['status'] in (301, 302, 303) else method
                continue
            response['url'] = url
            return response
        raise ValueError('redirect limit exceeded')


CSRF_INPUT = re.compile(r'<input\b[^>]*>', re.I | re.S)


def extract_csrf(text, wanted=None):
    for tag in CSRF_INPUT.findall(text):
        attrs = _attrs(tag)
        name = attrs.get('name')
        if not name or 'value' not in attrs:
            continue
        if wanted:
            if name == wanted:
                return name, attrs['value']
            continue
        if re.search(r'csrf|xsrf|authenticity|token', name, re.I):
            return name, attrs['value']
    return None


def login(config, fetcher):
    auth = config.get('auth') or {}
    kind = auth.get('type')
    if kind in (None, '', 'none'):
        return dict(authenticated=False, type='none')
    if kind == 'bearer':
        token = os.environ.get(auth.get('token_env') or '', '')
        require(nonempty(token), 'bearer token environment variable is empty')
        fetcher.headers['Authorization'] = 'Bearer ' + token
        return dict(authenticated=True, type='bearer')
    if kind != 'form':
        raise ValueError('auth type must be form, bearer or none')
    username = os.environ.get(auth.get('username_env') or '', '')
    password = os.environ.get(auth.get('password_env') or '', '')
    require(nonempty(username) and nonempty(password), 'credential environment variables are empty')
    page = fetcher.request('GET', auth['login_url'])
    token = extract_csrf(page['body'].decode('utf-8', 'replace'), auth.get('csrf_field'))
    form = {auth.get('username_field') or 'username': username,
            auth.get('password_field') or 'password': password}
    if token:
        form[token[0]] = token[1]
    response = fetcher.request('POST', auth['login_url'],
                               data=urllib.parse.urlencode(form),
                               headers={'Content-Type': 'application/x-www-form-urlencoded'})
    require(response['status'] < 400, f'login failed with status {response["status"]}')
    return dict(authenticated=True, type='form', status=response['status'],
                csrf=bool(token))


def verify(config, fetcher):
    url = config.get('verify_url')
    if not url:
        return dict(verified=False, reason='no verify_url configured')
    response = fetcher.request('GET', url)
    login_url = (config.get('auth') or {}).get('login_url')
    landed = response.get('url') or url
    if login_url and landed.rstrip('/') == login_url.rstrip('/'):
        raise ValueError('session verification landed on the login page')
    require(response['status'] < 400, f'session verification failed with status {response["status"]}')
    return dict(verified=True, status=response['status'], url=landed)


# ---------------------------------------------------------------- execution

class Executor:
    def __init__(self, workflow, scope, config, *, send=None, sleep=time.sleep,
                 clock=time.monotonic, dry_run=True, allow_writes=False, max_requests=None):
        self.workflow = workflow
        self.ledger = workflow.l
        self.db = workflow.db
        self.scope = scope
        self.config = config
        self.fetcher = Fetcher(scope, config, send=send)
        self.sleep = sleep
        self.clock = clock
        self.dry_run = dry_run
        self.allow_writes = allow_writes
        self.max_requests = max_requests or config.get('max_requests') or 200
        self.rate = float(config.get('rate_per_second') or 1)
        require(self.rate > 0, 'rate_per_second must be positive')
        self.interval = 1.0 / self.rate
        self.requests = 0
        self.last = None
        self.patterns = list(config.get('redact_patterns') or [])

    def _wait(self):
        if self.last is not None:
            delay = self.last + self.interval - self.clock()
            if delay > 0:
                self.sleep(delay)
        self.last = self.clock()

    def _store(self, review, sequence, step, method, url, request, response, status, captured):
        identifier = ident('OBS')
        with self.db:
            self.db.execute(
                'INSERT INTO greybox_observations(id,review,sequence,step,method,url,request,response,status,captured,created) '
                'VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                (identifier, review, sequence, step, method, url,
                 json.dumps(request, ensure_ascii=False), json.dumps(response, ensure_ascii=False),
                 status, json.dumps(captured, ensure_ascii=False), now()))
            self.ledger.event(identifier, 'greybox_observation', f'{method} {url} {status}')
        return identifier

    def _capture(self, spec, response):
        if not spec:
            return None
        source = spec.get('from')
        if source == 'location':
            location = next((value for name, value in response['headers'].items()
                             if name.lower() == 'location'), '')
            if not location:
                return None
            segments = [segment for segment in urllib.parse.urlsplit(
                urllib.parse.urljoin(response.get('url') or '', location)).path.split('/') if segment]
            return segments[-1] if segments else None
        if source == 'json':
            try:
                value = json.loads(response['body'].decode('utf-8', 'replace'))
            except ValueError:
                return None
            for key in spec.get('path') or ['id']:
                value = value.get(key) if isinstance(value, dict) else None
                if value is None:
                    return None
            return str(value)
        if source == 'regex':
            match = re.search(spec['pattern'], response['body'].decode('utf-8', 'replace'))
            return match.group(1) if match else None
        return None

    def run(self, plan):
        review = plan['review']
        self.ledger.get('reviews', review)
        executed, skipped, blocked = [], [], []
        captures = {}
        if self.dry_run:
            return dict(dry_run=True, review=review, executed=[], skipped=[], blocked=[],
                        planned=len(plan['items']), requests=0,
                        notice='Dry run: nothing was sent. Use --apply to execute.')

        failed = set()
        for item in plan['items']:
            if item.get('depends_on') and item['depends_on'] in failed:
                skipped.append(dict(id=item['id'], reason='dependency failed'))
                failed.add(item['id'])
                continue
            url = item['url']
            for name, value in captures.get(item.get('sequence') or '', {}).items():
                url = url.replace('{' + name + '}', value)
            if '{' in urllib.parse.urlsplit(url).path:
                skipped.append(dict(id=item['id'], reason='unresolved capture'))
                failed.add(item['id'])
                continue
            if item['requires_write'] and not self.allow_writes:
                blocked.append(dict(id=item['id'], method=item['method'], url=url,
                                    reason='write blocked: --allow-writes not set'))
                failed.add(item['id'])
                continue
            if self.requests >= self.max_requests:
                blocked.append(dict(id=item['id'], reason='request cap reached'))
                break
            self._wait()
            content_type = self.config.get('content_type') or 'application/json'
            headers = {'Content-Type': content_type}
            payload = item.get('payload')
            if payload and content_type.startswith('application/x-www-form-urlencoded'):
                data = urllib.parse.urlencode(payload)
            else:
                data = json.dumps(payload) if payload else None
            try:
                response = self.fetcher.request(item['method'], url, data=data, headers=headers)
            except ValueError as error:
                blocked.append(dict(id=item['id'], url=url, reason=str(error)))
                continue
            self.requests += 1
            captured = self._capture(item.get('capture'), response) if item.get('capture') else None
            if captured:
                captures.setdefault(item.get('sequence') or '', {})['id'] = captured
            request_record = dict(method=item['method'], url=url,
                                  headers=sanitize_headers(dict(self.fetcher.headers, **headers),
                                                           self.patterns),
                                  body=sanitize_body(data or '', self.patterns))
            response_record = dict(status=response['status'],
                                   headers=sanitize_headers(response['headers'], self.patterns),
                                   body=sanitize_body(response['body'].decode('utf-8', 'replace'),
                                                      self.patterns))
            observation = self._store(review, item.get('sequence') or '', item['step'],
                                      item['method'], url, request_record, response_record,
                                      response['status'], captured)
            self.workflow.coverage.record(review, url, item['risk_area'], 'needs_follow_up',
                                          reason=f'{item["step"]} executed; status {response["status"]}; '
                                                 f'awaiting analyst classification')
            executed.append(dict(id=item['id'], observation=observation, status=response['status'],
                                 method=item['method'], url=url, captured=captured,
                                 cleanup=item.get('cleanup', False)))
        return dict(dry_run=False, review=review, executed=executed, skipped=skipped,
                    blocked=blocked, requests=self.requests, captures=captures,
                    notice='Executed requests are needs_follow_up in the coverage ledger until an analyst classifies them.')


# ---------------------------------------------------------------- storage and CLI

def store_endpoints(ledger, endpoints):
    added = 0
    with ledger.db:
        for item in endpoints:
            cursor = ledger.db.execute(
                'INSERT OR IGNORE INTO greybox_endpoints(method,url,source,fields) VALUES(?,?,?,?)',
                (item['method'], item['url'], item['source'],
                 json.dumps(item['fields'], ensure_ascii=False)))
            added += cursor.rowcount
    return added


def load_endpoints(ledger):
    rows = [dict(row) for row in ledger.db.execute(
        'SELECT method,url,source,fields FROM greybox_endpoints ORDER BY url,method')]
    for row in rows:
        row['fields'] = json.loads(row['fields'])
    return rows


def evidence_from_observation(workflow, observation, caption):
    row = workflow.l.rows('SELECT * FROM greybox_observations WHERE id=?', (observation,))
    require(row, 'unknown observation')
    row = row[0]
    request = json.loads(row['request'])
    reply = json.loads(row['response'])

    def headers(values):
        return ', '.join(f'{name}: {value}' for name, value in (values or {}).items()) or '(none)'

    body = '\n'.join([
        f"{request['method']} {request['url']}",
        f"status: {reply.get('status')}",
        'request headers: ' + headers(request.get('headers')),
        'request body: ' + (request.get('body') or '(empty)'),
        'response headers: ' + headers(reply.get('headers')),
        'response body:',
        reply.get('body') or '(empty)',
    ])
    require(len(body.encode()) <= 262144, 'observation too large for evidence')
    return workflow.l.evidence(row['review'], body, 'supporting', caption)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db', required=True)
    parser.add_argument('--config', required=True)
    sub = parser.add_subparsers(dest='cmd', required=True)

    inventory = sub.add_parser('inventory')
    inventory.add_argument('--har')
    inventory.add_argument('--openapi')
    inventory.add_argument('--html')
    inventory.add_argument('--routes')

    plan = sub.add_parser('plan')
    plan.add_argument('review')
    plan.add_argument('--output')
    plan.add_argument('--prefix', default='')

    run = sub.add_parser('run')
    run.add_argument('plan')
    run.add_argument('--apply', action='store_true')
    run.add_argument('--allow-writes', action='store_true')
    run.add_argument('--max-requests', type=int)

    evidence = sub.add_parser('evidence')
    evidence.add_argument('observation')
    evidence.add_argument('caption')

    session = sub.add_parser('session')
    session.add_argument('--apply', action='store_true')

    args = parser.parse_args()
    config = json.loads(Path(args.config).read_text(encoding='utf-8-sig'))

    from workflow import Workflow
    workflow = Workflow(args.db)
    ledger = workflow.l
    ledger.db.executescript(SCHEMA)
    try:
        meta = ledger.meta()
        require(nonempty(config.get('authorization_ref'))
                and config['authorization_ref'] == meta['authorization'],
                'config authorization_ref must match the engagement authorization')
        scope = Scope.from_config(config, meta)
        if args.cmd == 'inventory':
            groups = []
            if args.har:
                groups.append(endpoints_from_har(json.loads(Path(args.har).read_text(encoding='utf-8-sig'))))
            if args.openapi:
                groups.append(endpoints_from_openapi(json.loads(Path(args.openapi).read_text(encoding='utf-8-sig'))))
            if args.html:
                groups.append(endpoints_from_html(config['base_url'],
                                                  Path(args.html).read_text(encoding='utf-8-sig')))
            if args.routes:
                groups.append(endpoints_from_routes(config['base_url'],
                                                    Path(args.routes).read_text(encoding='utf-8-sig')))
            require(groups, 'supply at least one of --har --openapi --html --routes')
            items = merge_endpoints(*groups)
            accepted, rejected = partition_scope(items, scope)
            require(accepted, 'no endpoint in the supplied inventory is inside engagement scope')
            added = store_endpoints(ledger, accepted)
            print(json.dumps(dict(endpoints=len(accepted), added=added,
                                  total=len(load_endpoints(ledger)),
                                  skipped=len(rejected),
                                  skipped_sample=rejected[:5]), indent=2))
        elif args.cmd == 'plan':
            items = load_endpoints(ledger)
            require(items, 'inventory is empty; run the inventory command first')
            if args.prefix:
                items = [item for item in items
                         if urllib.parse.urlsplit(item['url']).path.startswith(args.prefix)]
            document = build_plan(items, config, args.review)
            if args.output:
                Path(args.output).write_text(json.dumps(document, indent=2), encoding='utf-8')
                print(args.output)
            else:
                print(json.dumps(document, indent=2))
        elif args.cmd == 'run':
            document = json.loads(Path(args.plan).read_text(encoding='utf-8-sig'))
            require(document.get('review'), 'plan requires a review')
            allowed = {method.upper() for method in config.get('allow_methods') or ['GET']}
            writes = {item['method'] for item in document['items'] if item['requires_write']}
            if args.allow_writes:
                missing = sorted(writes - allowed)
                require(not missing, 'config allow_methods must include: ' + ', '.join(missing))
            executor = Executor(workflow, scope, config, dry_run=not args.apply,
                                allow_writes=args.allow_writes, max_requests=args.max_requests)
            print(json.dumps(executor.run(document), indent=2))
        elif args.cmd == 'evidence':
            print(evidence_from_observation(workflow, args.observation, args.caption))
        else:
            fetcher = Fetcher(scope, config)
            if not args.apply:
                print(json.dumps(dict(dry_run=True, scope=sorted(scope.hosts),
                                      auth=(config.get('auth') or {}).get('type'),
                                      notice='Dry run: no login request sent.'), indent=2))
            else:
                print(json.dumps(dict(login=login(config, fetcher), verify=verify(config, fetcher)), indent=2))
    except (ValueError, KeyError, OSError, sqlite3.Error) as error:
        parser.exit(1, str(error) + '\n')
    finally:
        workflow.close()


if __name__ == '__main__':
    main()
