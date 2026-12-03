# Greybox: authenticated surface and CRUD testing (opt-in)

`greybox.py` is the only module in this harness that contacts a target. It is
separate from the offline core, imported by nothing else, and every run is
gated. Read this before the first run.

## What it does and does not do

Does:

- log in to a web application with a form or bearer token, keeping the session in
  a cookie jar;
- build an endpoint inventory from a HAR export, an OpenAPI document, an HTML
  page, or a route manifest;
- derive a test plan that includes CRUD sequences (create → read → update →
  delete) with a unique safe marker and a cleanup step;
- execute the plan at a bounded rate, check scope and method policy before every
  request, and store redacted request/response observations;
- turn observations into evidence rows, and record every executed request as
  `needs_follow_up` in the coverage ledger.

Does not:

- decide that a surface is clean. An executed request is a gap until an analyst
  classifies it (`coverage-record ... no_issue_found --evidence ...`);
- render a single-page app. See "SPA menus" below;
- escalate a finding, approve, release, or write a report;
- guess write payloads for arbitrary business logic. Supply `write_payload` or
  accept the generic `{name: marker}` probe and expect 4xx responses.

## Prerequisites

1. A ledger project already initialized with `core.py init`; its `authorization`
   string is the engagement reference.
2. A config file copied from `greybox.example.json` whose `authorization_ref`
   equals that string. A mismatch refuses to start.
3. Credentials in environment variables (`GREYBOX_USER`, `GREYBOX_PASS`), never
   in the config, the database, or a packet.
4. `allow_methods` listing the verbs you are authorized to send. `GET` only is
   the default. Writes additionally need `--allow-writes` at run time and
   `--apply`.

## SPA menus and features

A plain HTTP crawl sees server-rendered links and forms only. For a dashboard that
renders menus client-side, capture the route surface once, with the operator
logged in, in one of these ways, then feed it to `inventory`:

- `--har session.har` — export from DevTools after clicking through every menu;
  this also yields the XHR endpoints behind each screen.
- `--routes routes.txt` — one URL per line, taken from the address bar or the
  router config.
- `--openapi openapi.json` — if the backend publishes a spec, this is the best
  inventory source; combine it with a HAR to keep real query parameters.

Playwright is deliberately not a dependency of this repository. If you need
click-through crawling, run it separately and export a HAR or a route list; the
plan and the gates stay identical.

## Commands

```
# 1. inventory (no network; reads local artifacts)
python -E greybox.py --db $db --config greybox.local.json inventory --openapi openapi.json --har session.har

# 2. plan one scenario; writes stay blocked by policy until step 3
python -E greybox.py --db $db --config greybox.local.json plan $review --output plan.json

# 3. check the session and scope without sending anything else
python -E greybox.py --db $db --config greybox.local.json session
python -E greybox.py --db $db --config greybox.local.json session --apply

# 4. dry run (default) then execute reads
python -E greybox.py --db $db --config greybox.local.json run plan.json
python -E greybox.py --db $db --config greybox.local.json run plan.json --apply

# 5. execute writes, only after the method policy lists them
python -E greybox.py --db $db --config greybox.local.json run plan.json --apply --allow-writes

# 6. promote an observation to evidence, then review it in the normal pipeline
python -E greybox.py --db $db --config greybox.local.json evidence OBS-... 'Caption describing the capture'
```

## Gates, in order

1. `authorization_ref` must equal the engagement authorization.
2. Every URL is checked against `hosts`, `schemes` and `path_prefixes` before it
   is sent — including each redirect hop. An off-scope redirect is refused, not
   followed.
3. `allow_methods` decides which verbs the executor may use at all.
4. Writes need `--allow-writes`; the run refuses if the plan uses a verb that is
   not in `allow_methods`.
5. `--apply` is required for any request; without it the run is a dry run.
6. `rate_per_second` and `max_requests` bound the run; the cap stops execution.
7. `Authorization`, `Cookie`, `Set-Cookie`, API-key headers and configured
   `redact_patterns` are replaced with `<redacted>` before storage.

## Data model

- `greybox_endpoints` — deduplicated inventory (`method`, `url`, `source`,
  `fields`).
- `greybox_observations` — one row per executed request: redacted request and
  response JSON, status, sequence, step, captured id.
- Coverage: each executed request records `needs_follow_up` for
  `(surface, risk_area)`, so the ledger stays honest until an analyst classifies
  it. Update and delete on the same surface collapse into one entry (upsert).

## CRUD sequences

For a family such as `/api/users` (create) and `/api/users/{id}` (read, update,
delete), the planner emits:

| step | method | risk area | notes |
| --- | --- | --- | --- |
| create | POST | input-validation | captures the new id from `Location` |
| read | GET | object-level-authorization | uses the captured id |
| update | PUT/PATCH | access-control | same id |
| delete | DELETE | access-control | `cleanup: true`, runs last |

If create is blocked or fails to yield an id, the dependants are skipped and
reported as `dependency failed` / `unresolved capture`; nothing is sent against a
guessed id. The deleted object is the one this run created, identified by the
`safe_marker`, so cleanup never targets pre-existing data.

## Limits

- No JavaScript execution, no client-side menu clicking without an exported HAR
  or route list.
- No automatic vulnerability verdict, payload fuzzing catalogue, or brute force.
- No rollback beyond the DELETE step; if a target cannot delete, record the
  created marker manually and clean it up out of band.
- Scope is a host/path allow-list, not a DNS or IP pin. A compromised DNS answer
  is out of scope for this module.
