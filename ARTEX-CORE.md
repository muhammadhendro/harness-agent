# ARTEX-derived core in this harness

This document records what was taken from
[ARTEX](https://github.com/BaaRai/ARTEX) (AGPL-3.0, `main` at commit
`507309c9`), how it was adapted, and what was deliberately left out. No Go source
is bundled: each item below is an independent Python implementation of the
documented behaviour, written against this harness's SQLite evidence model.

## 1. Coverage ledger — `coverage_ledger.py`

Source: `db/coverage_ledger.go`, `agent/coverage_ledger.go` (ARTEX).

ARTEX gives every worker run a ledger row keyed by `(surface, risk_area)` with one
of five outcomes, then derives gaps. This harness keys on `(review, surface,
risk_area)` because a review is the scenario, and keeps the same five outcomes:

| Outcome | Meaning | Gap when |
| --- | --- | --- |
| `reported` | a finding was recorded | never |
| `no_issue_found` | tested, nothing found | evidence is empty |
| `ruled_out` | tested and excluded | reason is empty |
| `not_applicable` | not relevant to this surface | reason is empty |
| `needs_follow_up` | deliberately deferred | always |

Gaps also include `unrecorded_risk_class` for every mandatory class of the project
kind with no entry at all. That is the central invariant: **an unexamined class is
not clean**, and an absent finding never closes a class. The mandatory classes live
in `risk-catalog.json`, one list per kind (`web`, `api`, `mobile`, `infra`, `code`,
`redteam`), replacing ARTEX's `goal.vulnclass` dimension.

Ported details:

- field folding (control characters and U+2028/U+2029 to spaces, whitespace collapse)
  from `NormalizeCoverageField`;
- length limits (surface 200, risk area 64, evidence/reason 500) and the 2000-row cap;
- append-only `coverage_ledger_history` beside the upserted current row;
- a per-write gap warning (`recorded_with_gap`) instead of a hard refusal;
- completeness with an always-present caveat.

Deliberate deviations:

- a cited `EVD-...` id must belong to the same review (ARTEX accepts any string);
- completeness states are `complete / incomplete / in_progress / aborted / blocked /
  not_applicable`, derived from the scenario's review status and its run state,
  instead of ARTEX's task-timeout and budget end reasons;
- the release-bound draft omits the live completeness state (it flips on release);
  the ledger view, status, graph and published snapshot carry it.

Where it shows up: `workflow.coverage-record`, `coverage-ledger`, `workflow status`,
`workflow graph`, the released report's "Coverage (scenario)" section, the published
snapshot, and the `coverage_ledger` MCP tool available to the supervisor profile.

## 2. Hierarchical budgets — `budget.py`

Source: `agent/budget.go` (ARTEX).

Ported: `Unlimited` for zero/unset dimensions, `EffectiveBudget = min(own,
parent_remaining)`, non-negative `Remaining`, and `WrapupMargin` (5%, floor capped
at the capacity). `workflow reserve` now refuses a reservation that would eat the
reserve, and `status` reports `budget_state` with the ARTEX-style one-line summary.

Deviation: ARTEX floors the reserve at 20 000 tokens / 2 turns because its budgets
are large. This harness leaves the floor at 0 so a small test or demo budget still
works; `budget.margin(..., floor_tokens=..., floor_turns=...)` accepts floors.

An optional per-intent level (`workflow_intent_budget`, set with
`workflow budget --intent-tokens/--intent-calls`) caps one review task, exactly like
ARTEX's intent budget caps one worker run.

## 3. Leases and reclaim — `workflow.py`

Source: `db/intent_schedule.go`, `db/intent_admission.go` (ARTEX).

ARTEX derives `not_before_unix` server-side (rounding fractional timestamps up),
keeps scheduling in the node payload so archives preserve it, and compensates a
failed admission by discarding the open intent.

Ported shape: `claim()` issues a lease (`--lease`, default 900 s), `heartbeat()`
extends it, and `reclaim_expired()` returns a dead worker's task to `pending`,
invalidating the packet and marking its reservation failed. A claimed task is never
silently stolen; it must pass the lease deadline first.

Not ported: delayed `not_before` scheduling (this harness has no timer loop) and the
intent-admission rollback (tasks are created inside the same transaction as the run).

## 4. Untrusted-data envelope — `envelope.py`

Source: ARTEX ADR-001, `agent/untrusted_boundary.go`, `agent/data_envelope.go`.

Each packet gets a random nonce and an `untrusted_boundary` block; every evidence
body is also emitted as a framed block:

```
<untrusted-data nonce="…" field="evidence.EVD-…">
…
</untrusted-data nonce="…">
```

`neutralize()` collapses forged opening tags and closing markers inside the payload,
so a malicious evidence body cannot terminate its own frame. `check()` reports
missing markers, embedded closing markers and embedded tags, which is what a reviewer
or a wrapper should refuse on. The rule text names the nonce, so a block that arrives
under a different nonce is visibly foreign.

## 5. Planner frontier and dispatch — `orchestrator.py`

Source: the engine loop in ARTEX (`server/engine.go` planner/worker rounds,
`agent/planner.go`, `ReadyFrontier`).

`frontier()` is the read model a planner would see: active runs at their current
stage, operator gates, expired leases, unstarted candidates, and coverage gaps
(unexamined classes), ordered by priority. `dispatch()` is the serial worker loop:
reclaim, claim the oldest model stage, call the text-only adapter, submit, repeat,
and stop on the first refusal. It never approves or releases.

Not ported: parallel workers, course-correction steering, the event-driven wake-up,
worker trace search and the asset graph. Those need a live loop and live tooling,
which this harness deliberately does not have.

## Licence note

ARTEX is AGPL-3.0. This repository contains no ARTEX source and no ARTEX asset; it
reimplements documented behaviour against its own schema. If you later copy ARTEX
code (Go or otherwise) into this project, the AGPL-3.0 obligations apply to the
combined work — decide that deliberately, not by accident.
