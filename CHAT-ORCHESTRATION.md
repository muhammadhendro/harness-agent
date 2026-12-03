# Chat orchestration: one conversation drives the engagement

In conductor mode the supervisor profile stops being a read-only viewer and
becomes the orchestrator. You open one Hermes session, describe the target and
the authorization, and the agent runs the sequence itself: inventory, live
reads, evidence, candidate, review runs, validation, report.

Approval and release are the only two steps that carry a policy choice. By
default the conductor stops and asks you to run one CLI command. With
`-ChatApproval` it can perform them from chat, but only when you type the
confirmation phrase you put in `HARNESS_APPROVAL_PHRASE`.

## Enable

```powershell
.\Install.ps1 -Project EVIL -Apply -Conductor
# optional: let the conductor approve and release from chat with your phrase
$env:HARNESS_APPROVAL_PHRASE = 'CONFIRM-EVIL-01'
.\Install.ps1 -Project EVIL -Apply -Conductor -ChatApproval -UpdateExisting
```

Without `-Conductor` the supervisor stays metadata-only and cannot change
anything.

## Configure the profile once, then launch it

A generated profile is its own Hermes home: it has `config.yaml`, `.env`, `SOUL.md`
and `skills/` but starts with no model and no API key. Point `HERMES_HOME` at the
profile directory and configure it once:

```powershell
# Install.ps1 prints each profile name; find the supervisor one:
$profile = (Get-ChildItem "$HOME\.hermes\profiles" -Directory |
            Where-Object Name -like '*pentest-supervisor').FullName
$env:HERMES_HOME = $profile
hermes setup model        # or: hermes model
hermes status             # confirm model and provider
hermes mcp list           # conductor, 10 tools
hermes mcp test conductor # connects over stdio and lists the tools
```

If you already have a working `.env` in another Hermes home, copying the API key
lines into `<profile>\.env` is equivalent; the model/provider names live in the
profile's `config.yaml`.

Then launch the conversation. `Run-Hermes.ps1` sets `HERMES_HOME` to the profile,
changes into `projects/<id>/review-workspace` and starts `hermes chat`:

```powershell
$env:GREYBOX_USER = 'operator-account'; $env:GREYBOX_PASS = '...'
$env:HARNESS_APPROVAL_PHRASE = 'CONFIRM-EVIL-01'   # only with -ChatApproval
.\Run-Hermes.ps1 -Project EVIL -Role pentest-supervisor
```

Worker profiles launch the same way in their own window, and each claims only its
own stage:

```powershell
.\Run-Hermes.ps1 -Project EVIL -Role pentest-web-js
.\Run-Hermes.ps1 -Project EVIL -Role pentest-validator
```

These profiles live under the harness root (`$HOME\.hermes` by default), not the
default Hermes install root, so `hermes profile list` will not show them. Use the
launcher, or set `HERMES_HOME` yourself as above.

## Tools

```
mcp_conductor_engagement_status   project, scope, runs, tasks, next actions, gaps, budget
mcp_conductor_start_review        queue a run for a candidate, with specialists
mcp_conductor_dispatch_stages     run the advisory stages serially
mcp_conductor_run_until_gate      same, until the operator gate, specialists included
mcp_conductor_record_coverage     record what was examined per surface and risk class
mcp_conductor_publish_snapshot    publish metadata for the review agents
mcp_conductor_write_report        write the released Markdown report
mcp_conductor_reclaim_expired     recover tasks whose worker lease expired
mcp_conductor_record_retest       record fixed / still_present / cannot_confirm
mcp_conductor_approve_run         only with -ChatApproval, only with your phrase
mcp_conductor_release_run         only with -ChatApproval, only with your phrase
```

The conductor also gets the `terminal` and `file` toolsets, because inventory,
live execution and candidate preparation are CLI work: `greybox.py`, `core.py`,
`workflow.py`. Every gate inside those tools still applies (scope, `--apply`,
`allow_methods`, `--allow-writes`, request caps).

## The conversation, start to report

You:

> Target evil.id, engagement AUTH-EVIL-01, scope also www.evil.id. HAR is in
> projects/EVIL/inventory/session.har. The login form config is already in
> greybox.local.json. Inventory everything, test reads, then CRUD if allowed,
> validate, and write the report.

Conductor, in order:

1. `engagement_status` — confirms project, scope, authorization, budget.
2. `greybox.py inventory --har ...` — third-party hosts are skipped and reported.
3. Creates one review per menu/feature with `core.py review <asset> "<scenario>"`.
4. `greybox.py session --apply`, `plan`, `run --apply` — reads only until the
   operator authorizes writes.
5. `greybox.py evidence OBS-...` for the captures worth keeping, then a candidate
   JSON with exact quotes and `core.py candidate`.
6. `start_review` with the specialists that fit the kind, then
   `dispatch_stages model-config.local.json`.
7. At the approval gate it shows you: finding, bound quotes, risk, CVSS, and the
   draft. It does not proceed on its own.
8. You reply with the phrase (if chat approval is on); it calls `approve_run`,
   dispatches reporter and QA, calls `release_run`, `write_report`,
   `record_coverage` for every surface actually examined, and
   `publish_snapshot`.

You can interrupt at any time; every step is a normal database transaction, and
`reclaim_expired` recovers a dead worker.

## What the conductor cannot do

- Invent evidence or fabricate a quote; evidence rows carry hashes and quotes are
  checked against them.
- Approve or release without the phrase. Without `-ChatApproval` the tools do not
  exist in its session at all.
- Mark an unexamined risk class clean. Unrecorded classes stay gaps, and
  `no_issue_found` requires evidence.
- Send writes without both the verb in `allow_methods` and `--allow-writes`.
- Leave scope: every URL and redirect hop is checked against host/path scope.

## Residual risk of chat approval

The phrase lives in the operator environment and is typed by you. A conductor
that has already seen the phrase once could reuse it later in the same session.
Treat a chat-approval session as a human-in-the-loop session, not a cryptographic
gate: keep it short, set the phrase when you are ready, and unset it afterwards.
If you need the stronger guarantee, run without `-ChatApproval` and keep the two
CLI confirmations.

## Troubleshooting

- **No conductor tools**: the profile was generated without `-Conductor`;
  regenerate with `-UpdateExisting`.
- **`chat approval is disabled`**: expected; run the CLI command or enable
  `-ChatApproval`.
- **`confirmation phrase does not match`**: the phrase in your message differs
  from `HARNESS_APPROVAL_PHRASE` in the environment that launched Hermes.
- **`ledger belongs to another project`**: the profile is bound to a different
  project; regenerate it.
