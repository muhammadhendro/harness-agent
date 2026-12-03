import json
import os
import unittest
import urllib.parse
from unittest import mock

import greybox as g
from workflow import Workflow


def response(status, headers=None, body=''):
    return dict(status=status, headers=headers or {}, body=body.encode('utf-8'))


class FakeServer:
    """Deterministic stand-in for an authenticated dashboard."""

    def __init__(self):
        self.calls = []
        self.fail_login = False

    def __call__(self, method, url, headers, body):
        self.calls.append(dict(method=method, url=url, headers=headers,
                               body=body.decode('utf-8') if body else ''))
        path = urllib.parse.urlsplit(url).path
        if path == '/login' and method == 'GET':
            return response(200, {'Content-Type': 'text/html'},
                            '<form><input name="csrf_token" value="t123"></form>')
        if path == '/login' and method == 'POST':
            if self.fail_login:
                return response(400, {}, 'bad credentials')
            return response(302, {'Location': '/dashboard'}, '')
        if path == '/dashboard':
            return response(200, {}, '<a href="/api/users">users</a>')
        if path == '/me':
            return response(200, {}, '{"user":"analyst"}')
        if path == '/api/users' and method == 'POST':
            return response(201, {'Location': 'https://app.invalid/api/users/42'}, '{"id":42}')
        if path == '/api/users/42' and method == 'GET':
            return response(200, {'Set-Cookie': 'sid=supersecret'},
                            '{"id":42,"lease":"eyJhbGciOiJIUzI1NiJ9.payload.sig"}')
        if path == '/api/users/42' and method in ('PUT', 'PATCH'):
            return response(200, {}, '{"updated":true}')
        if path == '/api/users/42' and method == 'DELETE':
            return response(204, {}, '')
        return response(404, {}, 'not found')


CONFIG = {
    'base_url': 'https://app.invalid',
    'hosts': ['app.invalid'],
    'authorization_ref': 'AUTH-1',
    'auth': {'type': 'form', 'login_url': 'https://app.invalid/login',
             'username_env': 'GB_USER', 'password_env': 'GB_PASS', 'csrf_field': 'csrf_token'},
    'verify_url': 'https://app.invalid/me',
    'allow_methods': ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
    'rate_per_second': 1000,
    'max_requests': 20,
    'redact_patterns': [r'eyJ[A-Za-z0-9._-]+'],
}


class ScopeTest(unittest.TestCase):
    def setUp(self):
        self.scope = g.Scope(['app.invalid'], ['https'], ['/api'])

    def test_allows_in_scope(self):
        self.assertEqual(self.scope.check('https://app.invalid/api/users'),
                         'https://app.invalid/api/users')
        self.assertEqual(self.scope.check('https://APP.invalid/api/users#frag'),
                         'https://app.invalid/api/users')

    def test_rejects_out_of_scope(self):
        for url in ('https://evil.invalid/api', 'http://app.invalid/api',
                    'https://app.invalid/', 'https://app.invalid/admin',
                    'https://user:pass@app.invalid/api'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                self.scope.check(url)

    def test_scope_from_engagement_labels(self):
        scope = g.Scope.from_config({'base_url': 'https://app.invalid'}, {'scope': ['app.invalid']})
        self.assertIn('app.invalid', scope.hosts)


class InventoryTest(unittest.TestCase):
    def test_har_and_openapi_and_dedupe(self):
        har = {'log': {'entries': [
            {'request': {'method': 'GET', 'url': 'https://app.invalid/api/users?b=2&a=1',
                         'queryString': [{'name': 'a'}, {'name': 'b'}]}},
            {'request': {'method': 'POST', 'url': 'https://app.invalid/api/users',
                         'postData': {'params': [{'name': 'name'}]}}},
        ]}}
        openapi = {'servers': [{'url': 'https://app.invalid'}], 'paths': {
            '/api/users': {'get': {'parameters': [{'name': 'page', 'in': 'query'}]},
                           'post': {'requestBody': {'content': {'application/json': {
                               'schema': {'properties': {'name': {}, 'role': {}}}}}}}},
            '/api/users/{id}': {'get': {}, 'delete': {}},
        }}
        items = g.merge_endpoints(g.endpoints_from_har(har), g.endpoints_from_openapi(openapi))
        keys = [(item['method'], item['url']) for item in items]
        self.assertEqual(len(keys), len(set(keys)))
        post = [item for item in items if item['method'] == 'POST'][0]
        self.assertEqual(post['fields'], ['name', 'role'])
        get = [item for item in items if item['url'] == 'https://app.invalid/api/users?a=1&b=2']
        self.assertEqual(len(get), 1)

    def test_partition_scope_drops_third_party_hosts(self):
        items = [g.endpoint('GET', 'https://app.invalid/api/users', 'har'),
                 g.endpoint('GET', 'https://analytics.invalid/collect', 'har'),
                 g.endpoint('GET', 'https://cdn.invalid/lib.js', 'har')]
        accepted, rejected = g.partition_scope(items, g.Scope(['app.invalid'], ['https']))
        self.assertEqual([item['url'] for item in accepted], ['https://app.invalid/api/users'])
        self.assertEqual(len(rejected), 2)
        self.assertIn('outside engagement scope', rejected[0]['reason'])

    def test_html_forms_and_routes(self):
        html = ('<a href="/dashboard">x</a>'
                '<form method="post" action="/api/login">'
                '<input name="user"><input name="pass" type="password"></form>')
        items = g.endpoints_from_html('https://app.invalid/', html)
        self.assertIn(('GET', 'https://app.invalid/dashboard'),
                      [(item['method'], item['url']) for item in items])
        form = [item for item in items if item['method'] == 'POST'][0]
        self.assertEqual(form['fields'], ['pass', 'user'])
        routes = g.endpoints_from_routes('https://app.invalid', '["/a", "https://app.invalid/b"]')
        self.assertEqual([item['url'] for item in routes],
                         ['https://app.invalid/a', 'https://app.invalid/b'])


class PlanTest(unittest.TestCase):
    def test_crud_sequence(self):
        endpoints = [g.endpoint('POST', 'https://app.invalid/api/users', 'openapi', ['name']),
                     g.endpoint('GET', 'https://app.invalid/api/users/{id}', 'openapi'),
                     g.endpoint('PUT', 'https://app.invalid/api/users/{id}', 'openapi', ['name']),
                     g.endpoint('DELETE', 'https://app.invalid/api/users/{id}', 'openapi')]
        plan = g.build_plan(endpoints, CONFIG, 'REV-1')
        steps = [(item['step'], item['method'], item['depends_on'] is not None,
                  item.get('cleanup')) for item in plan['items']]
        self.assertEqual(steps, [('create', 'POST', False, False),
                                 ('read', 'GET', True, False),
                                 ('update', 'PUT', True, False),
                                 ('delete', 'DELETE', True, True)])
        self.assertEqual(plan['counts']['sequences'], 1)
        self.assertEqual(plan['items'][0]['capture'], {'from': 'location'})
        self.assertIn('name', plan['items'][0]['payload'])

    def test_read_only_endpoints_are_single_items(self):
        plan = g.build_plan([g.endpoint('GET', 'https://app.invalid/dashboard', 'html')],
                            CONFIG, 'REV-1')
        self.assertEqual(plan['counts'], {'items': 1, 'reads': 1, 'writes': 0, 'sequences': 0})
        self.assertFalse(plan['items'][0]['requires_write'])


class ExecutionTest(unittest.TestCase):
    def setUp(self):
        self.workflow = Workflow(':memory:')
        self.addCleanup(self.workflow.close)
        self.ledger = self.workflow.l
        self.ledger.db.executescript(g.SCHEMA)
        self.ledger.init('synthetic', 'web', 'AUTH-1', ['app.invalid'])
        self.asset = self.ledger.asset('app.invalid', 'application')
        self.review = self.ledger.review(self.asset, 'Greybox dashboard')
        self.server = FakeServer()
        self.scope = g.Scope.from_config(CONFIG, {'scope': ['app.invalid']})
        self.endpoints = [g.endpoint('GET', 'https://app.invalid/dashboard', 'html'),
                          g.endpoint('POST', 'https://app.invalid/api/users', 'openapi', ['name']),
                          g.endpoint('GET', 'https://app.invalid/api/users/{id}', 'openapi'),
                          g.endpoint('PUT', 'https://app.invalid/api/users/{id}', 'openapi', ['name']),
                          g.endpoint('DELETE', 'https://app.invalid/api/users/{id}', 'openapi')]
        self.plan = g.build_plan(self.endpoints, CONFIG, self.review)

    def executor(self, **kwargs):
        options = dict(send=self.server, sleep=lambda seconds: None, dry_run=False,
                       allow_writes=True)
        options.update(kwargs)
        return g.Executor(self.workflow, self.scope, CONFIG, **options)

    def test_dry_run_sends_nothing(self):
        result = self.executor(dry_run=True).run(self.plan)
        self.assertTrue(result['dry_run'])
        self.assertEqual(self.server.calls, [])
        self.assertEqual(result['planned'], len(self.plan['items']))

    def test_writes_are_blocked_without_approval(self):
        result = self.executor(allow_writes=False).run(self.plan)
        self.assertEqual([step['method'] for step in result['executed']], ['GET'])
        self.assertEqual({step['method'] for step in result['blocked']}, {'POST'})
        self.assertEqual({step['reason'] for step in result['skipped']}, {'dependency failed'})
        self.assertEqual(result['requests'], 1)

    def test_crud_sequence_runs_and_captures(self):
        result = self.executor().run(self.plan)
        self.assertEqual([step['method'] for step in result['executed']],
                         ['POST', 'GET', 'PUT', 'DELETE', 'GET'])
        read = [step for step in result['executed'] if step['method'] == 'GET'][0]
        self.assertEqual(read['url'], 'https://app.invalid/api/users/42')
        self.assertEqual(result['captures'], {self.plan['items'][0]['sequence']: {'id': '42'}})
        self.assertEqual([step['status'] for step in result['executed']], [201, 200, 200, 204, 200])

    def test_observations_are_sanitized(self):
        result = self.executor().run(self.plan)
        rows = self.ledger.rows('SELECT * FROM greybox_observations ORDER BY id')
        self.assertEqual(len(rows), len(result['executed']))
        read = self.ledger.rows(
            "SELECT * FROM greybox_observations WHERE method='GET' AND url LIKE '%/api/users/42'")
        stored = json.loads(read[0]['response'])
        self.assertIn('<redacted>', stored['body'])
        self.assertEqual(stored['headers']['Set-Cookie'], '<redacted>')
        self.assertNotIn('supersecret', read[0]['response'])
        self.assertNotIn('eyJhbGciOiJIUzI1NiJ9', read[0]['response'])
        self.assertNotIn('supersecret', json.dumps(result))

    def test_every_request_becomes_a_coverage_gap(self):
        result = self.executor().run(self.plan)
        self.assertEqual(len(result['executed']), 5)
        # update and delete share (surface, risk_area), so the ledger upserts them
        ledger = self.workflow.status()['coverage_ledger']
        self.assertEqual(ledger['counts']['needs_follow_up'], 4)
        self.assertGreater(ledger['gaps'], 0)

    def test_request_cap_stops_execution(self):
        result = self.executor(max_requests=2).run(self.plan)
        self.assertEqual(result['requests'], 2)
        self.assertTrue(any('cap reached' in step.get('reason', '') for step in result['blocked']))

    def test_off_scope_redirect_is_blocked(self):
        def redirecting(method, url, headers, body):
            self.server.calls.append(dict(method=method, url=url, headers=headers, body=''))
            if urllib.parse.urlsplit(url).path == '/api/users/42':
                return response(302, {'Location': 'https://evil.invalid/steal'}, '')
            return self.server(method, url, headers, body)

        result = self.executor(send=redirecting).run(self.plan)
        read = [step for step in result['executed'] if step['url'].endswith('/api/users/42')]
        self.assertEqual(read, [])
        self.assertTrue(any('outside engagement scope' in step.get('reason', '')
                            for step in result['blocked']))

    def test_observation_becomes_evidence(self):
        result = self.executor().run(self.plan)
        observation = result['executed'][1]['observation']
        evidence = g.evidence_from_observation(self.workflow, observation, 'Greybox observation')
        row = self.ledger.checked(evidence)
        self.assertEqual(row['review'], self.review)
        self.assertIn('GET https://app.invalid/api/users/42', row['body'])
        finding = self.ledger.candidate(dict(
            review=self.review, title='Synthetic greybox observation', category='Configuration',
            description='Synthetic only.', author='pentest-web',
            bindings=[dict(evidence=evidence, quote='GET https://app.invalid/api/users/42')]))
        self.assertEqual(len(self.ledger.verify(finding)), 1)


class LoginTest(unittest.TestCase):
    def setUp(self):
        self.server = FakeServer()
        self.scope = g.Scope(['app.invalid'], ['https'])
        self.fetcher = g.Fetcher(self.scope, CONFIG, send=self.server)

    def test_form_login_carries_csrf_and_credentials(self):
        with mock.patch.dict(os.environ, {'GB_USER': 'analyst', 'GB_PASS': 'pw'}):
            result = g.login(CONFIG, self.fetcher)
        self.assertTrue(result['csrf'])
        post = [call for call in self.server.calls if call['method'] == 'POST'][0]
        form = urllib.parse.parse_qs(post['body'])
        self.assertEqual(form['username'], ['analyst'])
        self.assertEqual(form['csrf_token'], ['t123'])
        self.assertEqual(post['url'], 'https://app.invalid/login')

    def test_login_failure_is_reported(self):
        self.server.fail_login = True
        with mock.patch.dict(os.environ, {'GB_USER': 'analyst', 'GB_PASS': 'pw'}):
            with self.assertRaisesRegex(ValueError, 'login failed'):
                g.login(CONFIG, self.fetcher)

    def test_missing_credentials_refuse(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, 'credential environment'):
                g.login(CONFIG, self.fetcher)

    def test_bearer_header_is_used_and_never_stored(self):
        config = dict(CONFIG, auth={'type': 'bearer', 'token_env': 'GB_TOKEN'})
        fetcher = g.Fetcher(self.scope, config, send=self.server)
        with mock.patch.dict(os.environ, {'GB_TOKEN': 'tok-123'}):
            g.login(config, fetcher)
            fetcher.request('GET', 'https://app.invalid/me')
        self.assertEqual(self.server.calls[-1]['headers']['Authorization'], 'Bearer tok-123')
        self.assertEqual(g.sanitize_headers(self.server.calls[-1]['headers'])['Authorization'],
                         '<redacted>')

    def test_verify_detects_login_landing(self):
        def bounced(method, url, headers, body):
            if urllib.parse.urlsplit(url).path == '/me':
                return response(302, {'Location': 'https://app.invalid/login'}, '')
            return response(200, {}, 'login page')

        fetcher = g.Fetcher(self.scope, CONFIG, send=bounced)
        with self.assertRaisesRegex(ValueError, 'landed on the login page'):
            g.verify(CONFIG, fetcher)


if __name__ == '__main__':
    unittest.main()
