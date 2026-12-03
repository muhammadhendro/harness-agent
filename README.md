# Cybersecurity Harness v0.8 — Hermes chat orchestration + automation + ARTEX-derived core

Windows-first, local, evidence-driven security review harness. The package implements the workflow from an operator-supplied candidate finding and sanitized evidence to independent review, risk, approval, reporting, QA, release and retest. It does not perform live scanning, exploitation, credential operations or autonomous attack planning in its offline core. The opt-in `greybox.py` module can drive an authorized authenticated session with scope, method and rate gates; see [GREYBOX.md](GREYBOX.md). Hermes profiles can drive the work themselves: each profile is bound to one role and one project, calls the workflow over MCP to claim a packet and submit a result, and carries the guides for that stage as profile skills. The supervisor can run as a **conductor** that orchestrates a whole engagement from one chat session; approval and release stay operator commands unless chat approval is enabled with an explicit phrase. See [AGENT-LOOP.md](AGENT-LOOP.md) and [CHAT-ORCHESTRATION.md](CHAT-ORCHESTRATION.md).

It does not bundle ARTEX or copy Go source. Concepts adapted from ARTEX: asset/review graphs, evidence binding, durable state, budgets and approval.

v0.8 adds unattended execution: `dispatch` now advances specialist stages too, `worker.py` runs every role as a daemon (`--roles all`, `--once`, `--continue-on-error`), and the conductor gained `run_until_gate`. Approval and release stay operator-only.

v0.7 adds chat orchestration: `Install.ps1 -Conductor` turns the supervisor into an orchestrator with `engagement_status`, `start_review`, `dispatch_stages`, `record_coverage`, `publish_snapshot`, `write_report`, `reclaim_expired` and `record_retest`, plus terminal/file toolsets. `-ChatApproval` adds `approve_run`/`release_run`, gated by the operator's `HARNESS_APPROVAL_PHRASE`.

v0.6 adds the agent loop: per-role MCP tools (`next_actions`, `claim_packet`, `heartbeat`, `submit_result`, `record_coverage`, `status`), generated profile skills from `review-skills.json`, and `-Live` to give domain profiles terminal/file toolsets. No approval tool exists.

v0.5 adds the greybox module: authenticated inventory (HAR, OpenAPI, HTML, route list), a coverage-driven CRUD plan, a gated executor, and observations that become evidence.

v0.4 adds the parts of ARTEX that map onto an offline review: a **risk-class coverage ledger** (an unexamined class is never clean), **hierarchical budgets with a wrap-up reserve**, **leases with reclaim**, a **nonce-tagged untrusted-data envelope**, and a **planner frontier plus serial dispatch**. See [ARTEX-CORE.md](ARTEX-CORE.md) for the source-file mapping, the deviations and the licence note.

The asset and review graphs follow the linked-record pattern described in the [ARTEX architecture](https://github.com/BaaRai/ARTEX/blob/507309c94da0c9f433030d4b11303cbe35ba6ad5/docs/ARCHITECTURE.md). The Python implementation uses these links to trace each offline review from its scoped asset to its evidence, finding and workflow status.

## 1. Install (PowerShell)

Use Python 3.11+, uv, Hermes and OpenCode already installed. Keep this directory at a stable path. Use separate Windows accounts/VMs for client data, no administrator rights. Read `Install.ps1` and inspect the effective permissions and provider destination before use.

```powershell
Expand-Archive "$HOME\Downloads\cyber-harness-v3.zip" -DestinationPath "$HOME\AI-Harness"
cd "$HOME\AI-Harness\cyber-harness-v3"
hermes --version
opencode --version
uv --version
.\Install.ps1 -Project demo
.\Install.ps1 -Project demo -Apply
```

The installer detects the OpenCode major version. Use `-OpenCodeMajor 1` or `-OpenCodeMajor 2` to generate config for an explicit version. The default is dry run. New Hermes profiles start with their own config, SOUL and credentials file under `-HermesHome`, which defaults to `$HOME\.hermes` for this harness. Configure the provider for each profile before sending packets. Pass the same `-HermesHome` to `Run-Hermes.ps1` when using a custom root. Existing profiles are skipped unless you pass `-UpdateExisting`, which backs up config and SOUL and preserves the provider settings. Use `-OnlyOpenCode` to skip Hermes or `-Roles` to select which Hermes profiles to generate.

See [TEST-RESULTS.txt](TEST-RESULTS.txt) for the tested runtimes and the verification limits.

## 2. Test a full workflow without a model

```powershell
uv run python -E -m unittest -v
uv run python -E demo_v3.py --output .\demo-output
Get-Content .\demo-output\report.md
Get-Content .\demo-output\status.json
```

The demo uses synthetic evidence, reviewer decisions and approvals. Choose an output directory without an existing `ledger.db`. To test profile MCP integration with the legacy demo, run `uv run python -E demo.py` and use the installed project `demo`. The `-E` flag keeps Python from inheriting interpreter settings from a parent agent shell.

## 3. Create a real authorized review project

Bootstrap the layout, scope file, ledger, one asset per scope label and a bound greybox config in one step:

```powershell
python -E scaffold.py --project WEB-001 --kind web --scope app.example.test --authorization "AUTH-2026-014" --base-url https://app.example.test
```

It prints the ordered runbook for the kind. The full operator sequence for a web engagement is in [RUNBOOK-WEB.md](RUNBOOK-WEB.md).

Reuse only sanitized, approved data; no credentials/PII/raw traffic containing secrets. Prepare `$base\scope.json` with:

```json
{"project":"WEB-001","kind":"web","authorization":"approval reference, not secret","scope":["app.example.test"]}
```

`kind`: web, mobile, infra, api, code, redteam (defensive documentation). `scope` is exact asset labels; NOT a firewall or URL/DNS scope check. Use `core.py` for asset, review, evidence and candidate ingestion. Create an asset, register individual scenarios and collect evidence manually outside the package. Use exact evidence IDs and captions; a quote/hash does not establish real-world truth.

```powershell
$base = '.\projects\WEB-001'
New-Item -ItemType Directory -Force "$base\exchange" | Out-Null
$db = "$base\ledger.db"
# Save scope.json above first
uv run python -E core.py --db $db init "$base\scope.json"
uv run python -E core.py --db $db asset 'app.example.test' 'application'
# assign returned ID to $asset (without JSON quotes)
uv run python -E core.py --db $db review $asset 'operator-verified scenario ID'
# assign returned ID to $review; save sanitized.txt first
uv run python -E core.py --db $db evidence $review "$base\sanitized.txt" supporting 'Caption describing evidence' --sanitized
# fill candidate JSON from examples/candidate.json with returned review and evidence IDs
uv run python -E core.py --db $db candidate "$base\candidate.json"
# assign returned finding ID to $f
uv run python -E workflow.py --db $db start $f
# assign returned RUN ID to $run
uv run python -E workflow.py --db $db status
```

Record what was examined per risk class (one row per surface and risk area). Omitting this leaves mandatory classes unexamined, which the ledger reports as open gaps and never as clean:

```powershell
uv run python -E workflow.py --db $db coverage-record $review 'app.example.test/login' injection no_issue_found --evidence $evidence
uv run python -E coverage_ledger.py --db $db summary
uv run python -E workflow.py --db $db coverage-ledger $review
```

Outcomes: `reported`, `no_issue_found` (needs `--evidence`), `ruled_out` and `not_applicable` (need `--reason`), `needs_follow_up`. Mandatory classes per kind come from `risk-catalog.json`.

`workflow.py` is the v3 pipeline. Do NOT use legacy `core.py validate/risk/approve/report` for v3-managed records. Legacy methods are blocked on v3-managed findings; old v2 reports don't show v3 releases. v3 has its own workflow state and report generator; the core candidate remains a candidate, with workflow state shown separately. One run per candidate; potential duplicate titles/category within a scenario are blocked, not merged. If rejected, needs_review, or qa_failed, operator must investigate and prepare a revised, separately identified candidate. No automatic revision/reopen or merge in this release.

For MCP snapshot:

```powershell
uv run python -E workflow.py --db $db publish "$base\exchange\snapshot.json"
.\Install.ps1 -Project WEB-001 -Apply -UpdateExisting
# Configure the printed supervisor profile with the approved provider.
.\Run-Hermes.ps1 -Project WEB-001 -Role pentest-supervisor
```

Only publish after reviewing all fields. `--include-text` requires CONFIRM. Quotes remain in the snapshot file even when bodies are omitted. Generated clients use the metadata-only MCP server. `overview` shows the project, record counts and coverage-ledger summary; `coverage_ledger()` returns the project ledger and `coverage_ledger(review_id)` one scenario's entries, gaps and completeness, so the supervisor can see an unexamined class without reading evidence bodies. `list_records('reviews')` supplies scenario IDs, and `get_review_context(review_id)` returns the scoped asset, finding states, bound evidence IDs, evidence hashes and current task. Use `offset` and `limit` to page findings and evidence within the scenario. Check current coverage proof with the operator's `graph` command. SQLite, packets and snapshots are plaintext. Keep them in a restricted workspace and configure an approved provider before sharing data.

## 4. Manual Hermes/OpenCode workflow (recommended for first run)

Conductor mode (`-Conductor`) makes the supervisor the chat orchestrator for a whole engagement; [CHAT-ORCHESTRATION.md](CHAT-ORCHESTRATION.md) has the conversation flow and the approval policy. Without it, each generated Hermes profile is bound to one role and one project and carries that stage's guides in its own `skills/` directory. The profile's workflow MCP server exposes `next_actions`, `claim_packet`, `heartbeat`, `submit_result`, `record_coverage` and `status`; the agent claims a packet, does the work and submits, while `approve` and `release` remain operator commands. The full loop is in [AGENT-LOOP.md](AGENT-LOOP.md).

The workflow runs validator, critic, risk, reporter and QA stages. To add specialist review, pass `--specialist` when starting the run. Specialists assess supplied evidence and cite the exact excerpts bound to the candidate.

| Project kind | `--specialist` | Evidence reviewed |
| --- | --- | --- |
| `web` | `recon` | Operator-supplied asset inventory and scope labels |
| `web` | `js` | Sanitized JavaScript excerpts and static reports |
| `web`, `api` | `authz` | Approved access policy and recorded access decisions |
| `mobile` | `mobile` | Android or iOS static analysis and configuration reports |
| `infra` | `infra` | Network inventory, patch reports and configuration exports |
| `code` | `code` | Source excerpts and static analysis findings |

Repeat the option to select multiple reviewers for a new candidate, for example `uv run python -E workflow.py --db $db start $f --specialist recon --specialist js`. For web projects the selected stages run in inventory, JavaScript, then authorization order. The queue persists across restarts. A request for more evidence pauses the run for operator review. The authorization packet asks for an exact policy and observation citation when both are available. Use fresh sessions for validation and independent critique. The QA packet includes the exact draft and its digest.

```powershell
uv run python -E workflow.py --db $db claim $run "$base\packet.json"
# optional: --lease 900 (default) sets the worker lease; heartbeat TASK extends it
$packet = Get-Content "$base\packet.json" -Raw | ConvertFrom-Json
.\Run-Hermes.ps1 -Project WEB-001 -Role $packet.role
# Or use .\Run-OpenCode.ps1 -Project WEB-001 -Role $packet.role
# Paste the sanitized packet and ask for the JSON specified by response_contract.
# save reviewed result.json then:
uv run python -E workflow.py --db $db submit $packet.task_id "$base\result.json"
uv run python -E workflow.py --db $db status
```

Repeat until approval. Manual `submit` requires operator CONFIRM. At approval and release, no claim is allowed. `approval` is review of finding and risk. `release` is approval of final report after QA pass.

```powershell
uv run python -E workflow.py --db $db approve $run 'operator' 'Reviewed candidate, evidence, validation, risk'
# claim / submit reporter and QA, then inspect QA and final draft from packet
uv run python -E workflow.py --db $db release $run 'operator' 'Reviewed exact QA-passed report'
uv run python -E workflow.py --db $db report $run "$base\report.md"
```

If a task was claimed and the session crashed, use `recover TASK-ID` with confirmation after ensuring no old worker is running. Old packets are invalidated. If writing the packet file fails after claim, recover the task. `workflow.status` shows attempts, usage, coverage and retest entries. Do not modify DB directly.

## 5. Optional automated advisory review via 9Router

`drive` uses the optional text-only loopback adapter for validator, critic, risk, reporter and QA. It pauses at a manual specialist task, approval, release or failure. The local gateway may forward data to external providers, so enable it only after authorizing export. Set distinct approved models for validator and critic.

```powershell
Copy-Item .\model-config.example.json .\model-config.local.json
notepad .\model-config.local.json
# Set endpoint to your verified 9Router local endpoint, actual model IDs,
# and allow_sanitized_export=true ONLY if authorized. Set key via env if needed.
uv run python -E workflow.py --db $db budget 250000 12
# optional per-task cap: --intent-tokens 60000 --intent-calls 4
# 5 percent of each budget is held back so a wrap-up step is always affordable
uv run python -E workflow.py --db $db drive $run .\model-config.local.json
uv run python -E workflow.py --db $db status
# inspect decisions then approve explicitly
uv run python -E workflow.py --db $db approve $run 'operator' 'Reviewed evidence and risk'
uv run python -E workflow.py --db $db drive $run .\model-config.local.json
# inspect the exact draft (QA packet), then release explicitly
uv run python -E workflow.py --db $db release $run 'operator' 'Reviewed QA-passed report'
uv run python -E workflow.py --db $db report $run "$base\report.md"
```

Use `model TASK-ID config.json` to request a single response without importing it. `drive` automatically imports model advisory JSON and stops on invalid response or disagreement. Operator confirmation is required before drive; operator approval and release are separate. Usage ledger reserves a conservative byte-based token estimate, settles on reported `total_tokens`, retains reservations on failed/unknown usage. No exact tokenizer, no cost ceiling in money, no guarantee provider honors max_tokens, no accounting for manual Hermes/OpenCode sessions. Reported usage may exceed reserved and the next call is blocked. Review budget numbers and provider limits. `drive` is serial and synchronous; no daemon or background scheduler. Do not run concurrent drivers for the same DB/task. Recover only after an abandoned call has stopped. Model adapter tested with mocked transport, not real gateway.

## 6. OpenCode and skills

```powershell
.\Run-OpenCode.ps1 -Project WEB-001
.\Run-OpenCode.ps1 -Project WEB-001 -Role pentest-api
```

OpenCode defaults to `pentest-supervisor`. The supervisor can read published metadata and delegate an operator-reviewed packet to the inventory, JavaScript, mobile, infrastructure or code reviewer when the packet names that role. Use a primary `pentest-api` session for authorization review and separate primary sessions for validator and critic. The launch scripts accept the role from `claim`. Operators still import and approve each result through the workflow CLI.

## 7. CVSS, retest, release

CVSS v3.1 base scores use FIRST formula in `cvss_base.py`. Complete base vector required; v4.0 only syntactically stored, no v4 score or full metric validation. Analyst severity is not silently replaced by CVSS; operator checks business context and consistency. References are not auto-verified. Report is Markdown (plain-text inspection recommended; do not render untrusted HTML). No DOCX/PDF exporter yet. QA is model advisory; operator must verify all claims. Retest is operator-reviewed new evidence on the same scenario; it doesn't alter the original report or automatically mark remediation complete.

```powershell
# ingest new sanitized evidence on original review; assign returned ID to $newEvidence
uv run python -E workflow.py --db $db retest $run $newEvidence cannot_confirm 'operator' 'Explain retest limitations'
```

Allowed outcomes: fixed, still_present, cannot_confirm. `status` exposes retest ledger. Coverage uses registered scenarios only, not all OWASP scenarios; seed applicable scenarios manually and use `core.py coverage` with evidence/rationale. No full standards corpus bundled.

## 8. Review graph and coverage proof

`workflow.py graph REVIEW-ID` exports one scenario's asset, evidence, candidates, run stages, task audit and coverage ledger (`entries`, `gaps`, `unexamined`, `completeness`). The graph includes IDs, current states and digests. Pending candidates appear as open work even if the scenario has a recorded review.

`workflow.py frontier` lists the ordered next actions across every run: expired leases (100), operator gates (90), claimable model and specialist stages (70/30), coverage gaps (50) and unstarted candidates (40). `workflow.py dispatch CONFIG --max-steps 8` runs the serial advisory loop over all active runs and stops on the first refusal, budget block or operator gate. `workflow.py reclaim` returns tasks whose lease expired to `pending` and invalidates their packets; `workflow.py heartbeat TASK` extends a lease.

`workflow.py coverage-draft REVIEW-ID INPUT.json` prepares an operator draft. The input contains `evidence_refs` (objects with `evidence` and `quote`) and `note` (the scope and limits of what was reviewed). Review the emitted JSON. `workflow.py record-coverage DRAFT.json OPERATOR` requires confirmation and checks the evidence quotes, digests and scenario context again before recording coverage. Added evidence or changed run state makes the prior attestation stale in the graph. This records evidence review for a registered scenario.

## 9. Architecture and limits

- Core: `core.py` SQLite asset/review/evidence/finding graph with SHA-256 and exact quotes; `workflow.py` state machine, role packets, leases, audit events, duplicate detection, approval and release digests.
- Automation: `worker.py` daemon (per role or all), `orchestrator.dispatch` over `ADVISORY_STAGES`, conductor `run_until_gate`. A budget is required; every call reserves against it and stops at the wrap-up reserve.
- Chat conductor: `conductor.py` (status, start, dispatch, coverage, publish, report, reclaim, retest, phrase-gated approve/release) and `conductor_mcp.py`. Only the supervisor profile can be generated in conductor mode; approval tools exist only with `--chat-approval` and only match `HARNESS_APPROVAL_PHRASE`.
- Agent loop: `agent_tools.py` role-bound claim/submit/coverage session with no operator path; `agent_mcp.py` the stdio server each non-supervisor profile uses. `setup.py` generates per-profile `skills/` from `review-skills.json` and, with `--agent-tools`/`Install.ps1 -Live`, adds terminal/file toolsets to domain roles only.
- Greybox: `greybox.py` scope checks, authenticated session, inventory parsers, plan/CRUD builder, gated executor, redacted observations and evidence promotion. Never imported by the offline core; dry run by default. Details in [GREYBOX.md](GREYBOX.md).
- ARTEX-derived: `coverage_ledger.py` (risk-class ledger, gaps, completeness), `budget.py` (hierarchical caps, wrap-up reserve, metering), `envelope.py` (nonce framing for untrusted text), `orchestrator.py` (frontier, serial dispatch). Details and deviations in [ARTEX-CORE.md](ARTEX-CORE.md).
- Model adapter: `model_review.py` with opt-in local gateway only, no model tools; it refuses to approve, release or rewrite a finding. Manual Hermes/OpenCode runtime remains available via existing role launch scripts. No automatic invocation of real Hermes/OpenCode profiles from the queue. `dispatch` is serial and synchronous, with no daemon, parallel workers or course correction.
- Policy: fixed routes, operator-approved scope labels, bounded payloads, role/digest checks, gated writes, no target network interface. This is not authenticated role identity, tamper-proof audit storage or an OS execution sandbox. A user with DB/code access can bypass checks. Keep local accounts/VMs isolated; no agent access to DB or operator shell. Model outputs and evidence are untrusted.
- Observability: SQLite task/usage/event records, status JSON (including `coverage_ledger` and `budget_state`), lease deadlines; no external tracing service or dashboard.
- Evaluation: deterministic unit tests + synthetic full lifecycle, not AI detection precision or real penetration-testing benchmarks.
- No recording proxy, live attack loop, automatic recon, exploitation, remote workers, CVSS v4 calculator, report document rendering, or automatic standards seeding. The greybox module is the only networked path: operator-supplied credentials, explicit `--apply`, read-only by default, writes behind two additional switches, and no vulnerability verdict. Coverage is only as complete as the entries an operator records; mandatory classes are a prompt to test, not a test.

## 10. Greybox: authenticated surface and CRUD testing (opt-in)

`greybox.py` is the only module that talks to a target. It logs in with a form or bearer token, inventories endpoints from a HAR export, an OpenAPI document, an HTML page or a route manifest, plans read checks plus create/read/update/delete sequences, and executes them only when every gate agrees. Credentials come from environment variables; requests and responses are stored redacted; each executed request becomes `needs_follow_up` in the coverage ledger until an analyst classifies it.

```powershell
Copy-Item .\greybox.example.json .\greybox.local.json
$env:GREYBOX_USER = 'operator-account'; $env:GREYBOX_PASS = '...'
uv run python -E greybox.py --db $db --config .\greybox.local.json inventory --openapi .\openapi.json --har .\session.har
uv run python -E greybox.py --db $db --config .\greybox.local.json plan $review --output .\plan.json
uv run python -E greybox.py --db $db --config .\greybox.local.json session --apply
uv run python -E greybox.py --db $db --config .\greybox.local.json run .\plan.json            # dry run
uv run python -E greybox.py --db $db --config .\greybox.local.json run .\plan.json --apply    # reads only
uv run python -E greybox.py --db $db --config .\greybox.local.json run .\plan.json --apply --allow-writes
uv run python -E greybox.py --db $db --config .\greybox.local.json evidence OBS-... 'Caption'
```

Gates: `authorization_ref` must equal the engagement authorization; every URL and redirect hop is checked against `hosts`/`path_prefixes`; `allow_methods` bounds the verbs; writes need both `--allow-writes` and a matching allow-list entry; `--apply` is required to send anything. Rate and request caps apply, and secret headers plus configured patterns are redacted before storage.

For a client-rendered dashboard, capture the menu surface once while logged in (DevTools HAR export or a route list) and feed it to `inventory`; this repository deliberately does not bundle a headless browser. Full details, the CRUD sequence table and the limits are in [GREYBOX.md](GREYBOX.md).

Legacy v0.2 commands and example import formats are documented in `LEGACY-V2.md` for reference only. Do not mix legacy release with v3 release.
