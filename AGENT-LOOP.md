# Hermes agent loop: pentest, validate, report

Each generated profile is bound to one project and one role. Instead of the
operator pasting packets and importing JSON by hand, the agent calls workflow
tools over MCP, claims one packet, does the stage's work, and submits. Approval
and release remain operator CLI commands; no tool exposes them.

## Profile to stage

| Profile | Stage | What it does | Live tools |
| --- | --- | --- | --- |
| `pentest-web-recon` | `web_recon` | reconcile the supplied inventory with scope labels | optional |
| `pentest-web-js` | `web_js` | review sanitized JavaScript evidence | optional |
| `pentest-api` | `authz_review` | compare approved policy with recorded decisions | optional |
| `pentest-mobile` | `mobile_review` | review static/config reports | optional |
| `pentest-infra` | `infra_review` | review inventory/patch/config exports | optional |
| `pentest-code` | `code_review` | review source and SAST excerpts | optional |
| `pentest-validator` | `validator` | independent validation of one finding | no |
| `pentest-critic` | `critic` | counter-evidence, blind to the validator | no |
| `pentest-risk` | `risk` | severity, CVSS vector, impact, remediation | no |
| `pentest-reporter` | `reporter` | summary bound to the approved finding | no |
| `pentest-qa` | `qa` | compare the exact draft to the approved facts | no |

`pentest-supervisor` is separate: metadata only (no evidence bodies, no writes).

## Tools the agent sees

The MCP server is registered as `workflow`, so Hermes exposes:

```
mcp_workflow_next_actions      ordered work for this role + operator gates + gaps
mcp_workflow_claim_packet      claim the next packet (or return the one already claimed)
mcp_workflow_heartbeat         extend the lease while working
mcp_workflow_submit_result     submit one JSON result for the claimed packet
mcp_workflow_record_coverage   record what was examined for one surface and risk class
mcp_workflow_status            runs, this stage's tasks, coverage, budget
```

There is no `approve`, `release`, `retest`, `budget` or `publish` tool. A result
that fails validation (wrong role, stale packet digest, missing evidence IDs,
empty limitations, invalid CVSS syntax) is rejected by the same code the
operator CLI uses, and the task stays claimed so the agent can correct it.

## The loop

1. Operator starts a run:

   ```powershell
   python -E workflow.py --db $db start $finding --specialist authz
   python -E workflow.py --db $db budget 250000 12 --intent-tokens 60000 --intent-calls 4
   ```

2. Operator launches the profile that owns the first stage:

   ```powershell
   .\Run-Hermes.ps1 -Project WEB-001 -Role pentest-api
   ```

3. The agent calls `next_actions`, then `claim_packet`. The packet carries
   `response_contract`, the framed evidence, the candidate digest and the skills
   for the stage. It works, then calls `submit_result` with exactly the required
   JSON (copying `role` and `packet_digest`).
4. The run advances to the next stage. A specialist returning `needs_evidence`
   stops the run for the operator; the agent must say so instead of inventing
   evidence.
5. Validator, critic, risk run the same way, then the run stops at `approval`:
   the agent reports the gate and cannot proceed.
6. Operator approves, then runs reporter and QA profiles, reviews the exact
   draft, and releases:

   ```powershell
   python -E workflow.py --db $db approve $run 'operator' 'Reviewed candidate, evidence and risk'
   python -E workflow.py --db $db release $run 'operator' 'Reviewed QA-passed draft'
   python -E workflow.py --db $db report $run "$base\report.md"
   ```

If a session dies mid-stage, `workflow.py reclaim` returns the task after the
lease expires, or the agent re-claims and receives its own packet back
(`already_claimed: true`).

## Prompt to give the agent

The profile SOUL already states the rules; a short first message is enough:

> Call next_actions and claim the packet for this role. Work only from the packet.
> Return exactly the response_contract JSON with role and packet_digest copied
> verbatim. Do not approve, release or claim another role's task. If the packet
> lacks evidence, stop and report what is missing.

## Skills attached to a profile

`setup.py` writes a `skills/` directory into each profile containing the guides
for that role, taken from `review-skills.json`:

- specialist: `evidence-check` + its domain guide (`authorization-review`,
  `web-javascript-review`, ...) + `<kind>-review`;
- validator: `evidence-check`, `independent-review`, `<kind>-review`;
- critic: `counterevidence`;
- risk: `risk-review`;
- reporter: `report-standard`;
- qa: `report-qa`.

Every role gets at least one guide, including the ones that are not a workflow
stage:

| Role | Guides |
| --- | --- |
| `pentest-supervisor` | `supervisor-brief` |
| `pentest-web` | `evidence-check`, `web-review` |
| `pentest-redteam` | `evidence-check`, `redteam-review` |
| `pentest-retest` | `retest-review` |
| `harness-dev` | `harness-review` |
| domain specialists | `evidence-check`, their stage guide, `<kind>-review` |
| reviewer stages | as listed above |
| any domain role with `-Live` | plus `greybox-live` |

Those guide slugs are harness-specific and do not collide with the general
skill library listed in `roles.json`. If you also want the library skills
installed for a profile, copy them into `<profile>/skills/` or enable an
external skills directory; the harness does not bundle them.

## Automation: every role runs on its own

`dispatch` now covers the specialist stages too (`web_recon`, `web_js`,
`authz_review`, `mobile_review`, `infra_review`, `code_review`) as well as
`validator`, `critic`, `risk`, `reporter` and `qa`. One call advances the whole
chain and stops at the operator gate.

Three ways to run it unattended:

1. **Conductor tool** — in chat: `run_until_gate(model-config.local.json)`.
   Advances every advisory stage, specialists included, then reports the gate.
2. **Worker daemon** — one process for one role, or all roles:

   ```powershell
   python -E worker.py --db $db --config .\model-config.local.json --roles all
   # single pass, useful in CI or cron:
   python -E worker.py --db $db --config .\model-config.local.json --roles all --once
   ```

   Each pass claims the next packet for a role, asks the adapter for the
   response the contract names, submits, and moves on. `--continue-on-error`
   recovers a refused task and retries; by default the daemon stops on the first
   refusal so a bad packet is not retried forever. A budget must be configured,
   because every call reserves against it.
3. **Profile sessions** — one `Run-Hermes.ps1` per role, in parallel windows.
   Use this when a human should watch each stage; the tools and gates are the
   same.

None of them approves or releases. When the chain reaches `approval`, the
conductor reports the gate and waits for the operator (or the CLI command).

## Live mode

`Install.ps1 -Live` adds the `terminal` and `file` toolsets to the domain
profiles so the agent can run the greybox CLI itself:

```powershell
.\Install.ps1 -Project WEB-001 -Apply -Live
```

The gates still apply: `session --apply` to log in, `run --apply` to send,
`--allow-writes` plus `allow_methods` for writes, scope and redirect checks on
every hop, and every executed request recorded as `needs_follow_up` coverage.
Reviewer profiles never get live tools; their job is to judge supplied evidence.

## Troubleshooting

- **Tools missing**: the `mcp` Python package must be installed for the Hermes
  runtime that launches the profile; MCP servers are discovered at startup, so
  restart the session after regenerating the profile.
- **`ledger belongs to another project`**: the profile was generated for a
  different project; regenerate with `Install.ps1 -Project <id> -UpdateExisting`.
- **`packet belongs to another role`**: a packet was claimed by a different
  profile; let that profile submit or run `workflow.py recover <task>`.
- **`task already claimed`**: the agent restarted; `claim_packet` returns the
  existing packet, or the operator runs `workflow.py reclaim` after the lease.
