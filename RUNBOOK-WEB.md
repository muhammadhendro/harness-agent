# Runbook: web target, first review to released report

Every command is offline unless it says `--apply`. Replace `$db`, `$base`, and the
IDs with the values the previous command printed. Run from the repository root.

## 0. Before anything

- Written authorization with an engagement reference you can store in the ledger.
- Default `kind: web` scope is an exact asset label list. Anything not listed is
  refused by `core.asset` and by the greybox scope check.
- A dedicated Windows account or VM; no administrator rights for the harness.
- Provider configured for the Hermes profiles you will use (credentials stay in
  each profile's `.env`).

## 1. Bootstrap the project

```powershell
python -E scaffold.py --project WEB-001 --kind web --scope app.example.test --authorization "AUTH-2026-014" --base-url https://app.example.test
```

This creates `projects/WEB-001/{exchange,inventory,evidence}`, `scope.json`,
`ledger.db`, one asset per scope label, and a `greybox.json` bound to the
authorization string. It prints the ordered runbook for this kind.

## 2. Inventory the surface (no network)

Export a HAR from the browser while logged in and clicking **every** menu and
feature, or list routes, or take the OpenAPI document if the backend publishes
one. Then:

```powershell
$base = '.\projects\WEB-001'
$db = "$base\ledger.db"
python -E greybox.py --db $db --config "$base\greybox.json" inventory --har "$base\inventory\session.har"
python -E greybox.py --db $db --config "$base\greybox.json" inventory --openapi "$base\inventory\openapi.json"
```

Endpoint count and per-source counts are printed. Nothing is sent.

## 3. Register one review per scenario (menu, feature, or endpoint family)

A **review** is the scenario you will examine; the **asset** is the scope label.
Register only what you will actually assess in this pass.

```powershell
python -E core.py --db $db review <asset-id> "WSTG-ATHZ-01 object access on /api/users/{id}"
python -E core.py --db $db review <asset-id> "WSTG-CONF-01 security headers on the dashboard shell"
```

Keep the scenario text stable; it is the anchor for coverage, evidence and the
final report.

## 4. Test the session, then plan and run

Login needs environment credentials (never in the config):

```powershell
Copy-Item "$base\greybox.json" "$base\greybox.local.json"   # then set auth + allow_methods
$env:GREYBOX_USER = 'operator-account'; $env:GREYBOX_PASS = '...'
python -E greybox.py --db $db --config "$base\greybox.local.json" session
python -E greybox.py --db $db --config "$base\greybox.local.json" session --apply
```

Session dry run prints the scope and auth type. `--apply` logs in and verifies;
it refuses if the session lands back on the login page.

```powershell
$review = 'REV-...'
python -E greybox.py --db $db --config "$base\greybox.local.json" plan $review --output "$base\plan.json"
python -E greybox.py --db $db --config "$base\greybox.local.json" run "$base\plan.json"            # dry run
python -E greybox.py --db $db --config "$base\greybox.local.json" run "$base\plan.json" --apply    # reads
```

Reads only until both write conditions are met: the verbs in
`allow_methods` **and** `--allow-writes`. Writes also run the cleanup DELETE.

```powershell
python -E greybox.py --db $db --config "$base\greybox.local.json" run "$base\plan.json" --apply --allow-writes
```

Every executed request is stored redacted and recorded in the coverage ledger as
`needs_follow_up`. Failures print `blocked`/`skipped` with a reason; nothing is
sent against a guessed object id.

## 5. Turn observations into evidence

```powershell
python -E greybox.py --db $db --config "$base\greybox.local.json" evidence OBS-... "GET /api/users/42 returned another tenant's record"
```

Manual captures follow the same rule: sanitize first, then

```powershell
python -E core.py --db $db evidence $review "$base\evidence\sanitized.txt" proof "Caption describing the capture" --sanitized
```

Evidence roles: `baseline`, `proof`, `verification`, `supporting`. Every finding
must quote an exact substring of bound evidence.

## 6. Candidate and review run

```powershell
# fill examples/candidate.json with review, evidence IDs and exact quotes, then
python -E core.py --db $db candidate "$base\candidate.json"
python -E workflow.py --db $db start $finding --specialist authz
python -E workflow.py --db $db budget 250000 12 --intent-tokens 60000 --intent-calls 4
python -E workflow.py --db $db status
```

Web specialists: `recon`, `js`, `authz`. They run in inventory → JavaScript →
authorization order, then validator. A specialist returning `needs_evidence`
stops the run for operator review.

Manual loop (recommended first run):

```powershell
python -E workflow.py --db $db claim $run "$base\packet.json"
# packet.json carries the role, the framed evidence and response_contract
.\Run-Hermes.ps1 -Project WEB-001 -Role <packet.role>
# or: .\Run-OpenCode.ps1 -Project WEB-001 -Role <packet.role>
# paste the packet, save the JSON result, then:
python -E workflow.py --db $db submit <task-id> "$base\result.json"
```

Advisory loop with a local gateway instead:

```powershell
python -E workflow.py --db $db dispatch .\model-config.local.json --max-steps 8
```

`dispatch` is serial; it stops at the operator gate. It never approves.

## 7. Operator gates, report, QA, release

```powershell
python -E workflow.py --db $db approve $run 'operator' 'Reviewed candidate, evidence and risk'
python -E workflow.py --db $db claim $run "$base\reporter-packet.json"   # reporter, then qa
python -E workflow.py --db $db release $run 'operator' 'Reviewed exact QA-passed draft'
python -E workflow.py --db $db report $run "$base\report.md"
```

The report includes the scenario coverage section: entries, open gaps and every
unexamined mandatory class. An absent finding never closes a class.

## 8. Close the coverage loop

Classify what you actually tested, per surface and risk class:

```powershell
python -E coverage_ledger.py --db $db record $review 'https://app.example.test/api/users/42' object-level-authorization no_issue_found --evidence $evidence --worker operator
python -E coverage_ledger.py --db $db summary
python -E workflow.py --db $db coverage-ledger $review
```

Outcomes: `reported`, `no_issue_found` (needs `--evidence`), `ruled_out` and
`not_applicable` (need `--reason`), `needs_follow_up`. Classes left without an
entry stay `unexamined` and are reported as gaps.

## 9. Publish to the supervisor profile

```powershell
python -E workflow.py --db $db publish "$base\exchange\snapshot.json"
.\Install.ps1 -Project WEB-001 -Apply -UpdateExisting
.\Run-Hermes.ps1 -Project WEB-001 -Role pentest-supervisor
```

The supervisor sees metadata only: `overview`, `list_records`,
`get_review_context` and `coverage_ledger`. It cannot read evidence bodies,
import results or approve.

## 10. Retest

After a fix, ingest new sanitized evidence on the original review and record it:

```powershell
python -E workflow.py --db $db retest $run <new-evidence-id> fixed 'operator' 'Compared exact response headers before and after'
```

Outcomes: `fixed`, `still_present`, `cannot_confirm`. The original released report
is not rewritten; the retest ledger is additive.

## Worked example: evil.id

Assumes you own the asset or hold written authorization, and that `evil.id` and
`www.evil.id` are the agreed scope labels. Rehearsed end to end offline with a
local HAR fixture (no requests sent).

```powershell
# 1. project, ledger, assets, bound greybox config
python -E scaffold.py --project EVIL --kind web --scope evil.id --scope www.evil.id --authorization "AUTH-EVIL-01" --base-url https://evil.id
# prints assets: { "evil.id": "AST-...", "www.evil.id": "AST-..." }

$base = '.\projects\EVIL'; $db = "$base\ledger.db"

# 2. inventory: log in, click every menu, export HAR, save as inventory/session.har
python -E greybox.py --db $db --config "$base\greybox.json" inventory --har "$base\inventory\session.har"
# endpoints in scope are stored; third-party hosts in the HAR are skipped and listed

# 3. one review per menu/feature (use the asset id printed above)
python -E core.py --db $db review AST-... "WSTG-ATHZ-01 object access on /api/users/{id}"

# 4. session, plan, execute (reads only)
# edit greybox.json: auth form (login_url, username_env, password_env, csrf_field) + verify_url
Copy-Item "$base\greybox.json" "$base\greybox.local.json"
$env:GREYBOX_USER = 'operator-account'; $env:GREYBOX_PASS = '...'
python -E greybox.py --db $db --config "$base\greybox.local.json" session --apply
python -E greybox.py --db $db --config "$base\greybox.local.json" plan REV-... --output "$base\plan.json"
python -E greybox.py --db $db --config "$base\greybox.local.json" run "$base\plan.json"            # dry run
python -E greybox.py --db $db --config "$base\greybox.local.json" run "$base\plan.json" --apply    # reads

# 5. promote a capture to evidence
python -E greybox.py --db $db --config "$base\greybox.local.json" evidence OBS-... "GET /api/users/42 returned another tenant record"

# 6. candidate, run, specialists, then the review chain
python -E core.py --db $db candidate "$base\candidate.json"
python -E workflow.py --db $db start $finding --specialist js --specialist authz
python -E workflow.py --db $db budget 250000 12 --intent-tokens 60000 --intent-calls 4

# 7. Hermes profiles: one per stage, each claims and submits over MCP
.\Install.ps1 -Project EVIL -Apply -Live
.\Run-Hermes.ps1 -Project EVIL -Role pentest-web-js
.\Run-Hermes.ps1 -Project EVIL -Role pentest-api
.\Run-Hermes.ps1 -Project EVIL -Role pentest-validator
.\Run-Hermes.ps1 -Project EVIL -Role pentest-critic
.\Run-Hermes.ps1 -Project EVIL -Role pentest-risk

# 8. operator gates
python -E workflow.py --db $db approve $run 'operator' 'Reviewed candidate, evidence and risk'
.\Run-Hermes.ps1 -Project EVIL -Role pentest-reporter
.\Run-Hermes.ps1 -Project EVIL -Role pentest-qa
python -E workflow.py --db $db release $run 'operator' 'Reviewed QA-passed draft'
python -E workflow.py --db $db report $run "$base\report.md"

# 9. classify what was actually tested, then publish
python -E coverage_ledger.py --db $db record $review 'https://evil.id/api/users/42' object-level-authorization reported --evidence $evidence
python -E workflow.py --db $db publish "$base\exchange\snapshot.json"
```

OpenCode covers the read-only review side: `Run-OpenCode.ps1 -Project EVIL -Role
pentest-supervisor` can read the published metadata and delegate a packet to the
specialist agents; it has no live toolsets and no workflow MCP, so the operator
still claims and imports (or runs the stage in Hermes instead).

## What the operator must supply

| Input | Why it cannot be automated |
| --- | --- |
| Authorization reference | Binds the ledger and the greybox config to one engagement. |
| Scope labels | The only allow-list; wrong labels mean refused assets. |
| HAR or route list | Client-rendered menus are not visible to plain HTTP. |
| Credentials in env | The harness never stores account credentials. |
| Scenario wording | The review anchor used by coverage and the report. |
| Classification of each surface | An executed request is not a verdict. |
| Approval and release | The model and the agent cannot approve. |
