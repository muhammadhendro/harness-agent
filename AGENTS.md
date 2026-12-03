# AGENTS.md — working rules for this repository

Offline, evidence-first security review harness for Windows. Python 3.11+,
SQLite, stdlib only at runtime (plus `pyyaml` and `fastmcp` for profiles/MCP).
No target connections, no scanning, no exploitation, no subprocess execution of
target tooling. Keep it that way unless the task is explicitly about adding a
gated, opt-in interface.

## Commands

```
python -m unittest -q                  # full suite (86 tests)
python -E demo_v3.py --output ./out    # synthetic end-to-end lifecycle
uv run python -E -m unittest -v        # what Install.ps1 runs
```

CLI entry points, all taking `--db <path>`:

- `core.py`      asset / review / evidence / finding graph (legacy v2 gates are guarded)
- `workflow.py`  v3+ state machine, packets, approvals, coverage, dispatch
- `coverage_ledger.py`  risk-class coverage entries and ledger reports
- `orchestrator.py`     planner frontier (read-only)
- `scaffold.py`         project bootstrap for one assessment kind

## Invariants — do not break these

1. **Evidence is bound, not summarised.** Every finding quotes exact substrings of
   sanitized evidence stored in SQLite; `Ledger.verify` re-checks the SHA-256 and the
   quote on every state transition. A quote proves integrity, never exploitability.
2. **Digests gate every hand-off.** Packets carry `packet_digest`; submissions must echo
   it. `Workflow.fresh()` recomputes the candidate digest and refuses stale work.
   Report release compares the exact QA-passed draft digest.
3. **The operator owns approval and release.** No model path may call `operator()`,
   `approve()`, or `release()`. `model_review.run_model` is text-only, loopback-only,
   and rejects tool calls in the response.
4. **An unexamined risk class is not clean.** `coverage_ledger.build_ledger` derives
   gaps from entries and mandatory classes only; it never reads findings to close a
   class. `no_issue_found` requires evidence, `ruled_out`/`not_applicable` require a
   reason, and both surface as gaps when missing.
5. **Untrusted text stays framed.** Anything an agent or operator wrote is wrapped by
   `envelope.wrap` with a per-claim nonce; `envelope.check` must return `[]` for a
   well-formed frame. Never interpolate agent text into a prompt without framing.
6. **Budgets keep a wrap-up reserve.** `budget.BudgetLedger.check` blocks dispatch when
   only the reserve is left (5% default). A child intent budget never exceeds the
   parent's remaining tokens.
7. **Scope is an explicit label allow-list.** Assets must exactly match
   `meta['scope']`; this is not a DNS/URL firewall.
8. **Agent profiles cannot approve by default.** `agent_tools.OPERATOR_ONLY`
   names the operator commands; the reviewer MCP server exposes none of them. The
   conductor exposes `approve_run`/`release_run` only when generated with
   `--chat-approval`, and each call must match `HARNESS_APPROVAL_PHRASE` from the
   operator environment; without it the tools do not exist in the session. The agent session opens a fresh
   SQLite connection per call because MCP tool calls run off the main thread.
9. **Greybox is opt-in and never imported by the core.** It requires a config
   whose `authorization_ref` equals `meta['authorization']`, checks every URL and
   redirect hop against host/path scope, defaults to a dry run, blocks writes
   unless `allow_methods` lists the verb *and* `--allow-writes` is passed, and
   redacts secret headers before storing an observation. An executed request is
   `needs_follow_up` coverage, never a clean verdict.

## Module map

| Module | Role |
| --- | --- |
| `core.py` | SQLite asset/review/evidence/finding graph, hashing, events |
| `workflow.py` | Runs, tasks, stages, packets, leases, approvals, budget wiring |
| `coverage_ledger.py` | Risk-class coverage ledger (port of ARTEX `db/coverage_ledger.go`) |
| `budget.py` | Hierarchical budget arithmetic and metering (ARTEX `agent/budget.go`) |
| `envelope.py` | Nonce-tagged untrusted-data frame (ARTEX ADR-001) |
| `orchestrator.py` | Planner frontier + serial dispatch loop |
| `greybox.py` | Opt-in authenticated inventory, CRUD plan, gated executor, observations |
| `scaffold.py` | Project skeleton: scope.json, ledger, assets, bound greybox config |
| `agent_tools.py` | Role-bound claim/submit/coverage session for MCP profiles |
| `agent_mcp.py` | Workflow MCP server for one profile role (no approval tools) |
| `conductor.py` / `conductor_mcp.py` | Chat orchestrator for the supervisor profile |
| `review_graph.py` | Linked asset/evidence/workflow view per scenario |
| `snapshot_reader.py` / `mcp_server.py` | Read-only published snapshot + MCP tools |
| `setup.py` | Hermes profiles and OpenCode agents, project-bound |
| `roles.json`, `review-skills.json`, `risk-catalog.json` | Role prompts, packet skills, mandatory risk classes |

## Style and conventions

- Compact, dependency-free functions; `require()` for preconditions, `ValueError` for
  operator errors. No prints from library code; CLI prints one JSON document.
- Every state change writes an `events` row via `Ledger.event`.
- New tables go in the module that owns them and are created with `CREATE TABLE IF NOT
  EXISTS`; schema changes to `workflow_tasks` use `ensure_column`.
- Tests use `Workflow(':memory:')` or a temp directory and synthetic fixtures only.
  Never add a test that needs the network, a model, or a real target. Greybox
  tests inject a fake `send` callable; no test may open a socket.
- When you port behaviour from ARTEX, record it in `ARTEX-CORE.md` and cite the file.
