"""Planner frontier and serial dispatch loop (ARTEX engine-loop analogue).

ARTEX wakes a planner when the exploration graph changes, dispatches one intent
at a time, and lets workers write back. This harness keeps the same shape
without live tooling:

* the *direction* comes from the coverage ledger (an unexamined risk class, an
  open gap) and from candidates that have no run yet;
* the *work item* is a workflow task already queued by `workflow.start`;
* dispatch claims one task at a time, uses the lease so a crashed worker is
  recoverable, and stops on the first budget or validation refusal.

Nothing here approves, releases or rewrites a finding, and no target is
contacted. Dispatch only replaces the manual `claim`/`model`/`submit` loop for
the text-only advisory stages.
"""
import argparse

from core import dump, now, require
from workflow import ADVISORY_STAGES, MODEL_STAGES, SPECIALIST_STAGES, Workflow

PRIORITY = {
    'reclaim': 100,
    'operator_gate': 90,
    'run_stage': 70,
    'coverage_gap': 50,
    'candidate': 40,
    'specialist_stage': 30,
}
MODEL_ROLES = {stage for stage in MODEL_STAGES}


def _runs(workflow):
    return workflow.l.rows(
        """SELECT r.id, r.finding, r.state, r.stage, f.title, f.category, f.review
           FROM workflow_runs r JOIN findings f ON f.id=r.finding ORDER BY r.created, r.id""")


def _tasks(workflow, run):
    rows = workflow.l.rows('SELECT * FROM workflow_tasks WHERE run=?', (run,))
    return {row['stage']: row for row in rows}


def frontier(workflow, limit=50):
    """Ordered next actions across every run and scenario of the project."""
    meta = workflow.l.meta()
    coverage = workflow.coverage.summary()
    items = []
    for run in _runs(workflow):
        tasks = _tasks(workflow, run['id'])
        task = tasks.get(run['stage'])
        if run['state'] != 'active' or task is None:
            continue
        role = SPECIALIST_STAGES.get(run['stage']) or (
            'pentest-' + run['stage'] if run['stage'] in MODEL_ROLES else None)
        base = dict(run=run['id'], finding=run['finding'], stage=run['stage'], role=role,
                    task=task['id'], task_state=task['state'], title=run['title'])
        if task['state'] == 'claimed' and task['lease_until'] and task['lease_until'] < now():
            items.append(dict(base, kind='reclaim', priority=PRIORITY['reclaim'],
                              action='reclaim the expired lease, then re-claim',
                              lease_until=task['lease_until']))
        elif task['state'] == 'claimed':
            items.append(dict(base, kind='run_stage', priority=PRIORITY['run_stage'],
                              action='submit or recover', lease_until=task['lease_until']))
        elif run['stage'] in ('approval', 'release'):
            items.append(dict(base, kind='operator_gate', priority=PRIORITY['operator_gate'],
                              action='claim the packet, then operator approve/release'))
        elif run['stage'] in MODEL_ROLES:
            items.append(dict(base, kind='run_stage', priority=PRIORITY['run_stage'],
                              action='claim and run the advisory model'))
        else:
            items.append(dict(base, kind='specialist_stage', priority=PRIORITY['specialist_stage'],
                              action='claim and run the assigned advisory reviewer'))
    for review in coverage['reviews']:
        for name in review['unexamined']:
            items.append(dict(kind='coverage_gap', priority=PRIORITY['coverage_gap'],
                              review=review['review'], scenario=review['scenario'],
                              risk_area=name, action='record a coverage entry for this risk class'))
    for finding in workflow.l.rows(
            """SELECT f.id, f.title, f.review, f.state FROM findings f
               LEFT JOIN workflow_runs r ON r.finding=f.id WHERE r.id IS NULL"""):
        if finding['state'] == 'candidate':
            items.append(dict(kind='candidate', priority=PRIORITY['candidate'],
                              finding=finding['id'], review=finding['review'],
                              title=finding['title'], action='start a review run'))
    items.sort(key=lambda item: (-item['priority'], item.get('run') or '', item.get('finding') or '',
                                 item.get('risk_area') or ''))
    return dict(
        project=meta['project'], kind=meta['kind'], items=items[:limit], total=len(items),
        counts={kind: sum(1 for item in items if item['kind'] == kind) for kind in PRIORITY},
        coverage_gaps=coverage['gaps'], incomplete_reviews=coverage['incomplete'],
        budget=workflow.budgets.state(),
        caveat='Ordering is advisory. The operator still approves, releases and records coverage.',
    )


def dispatch(workflow, config, max_steps=8):
    """Drive every active run whose current stage is a model stage, serially."""
    require(type(max_steps) is int and 1 <= max_steps <= 50, 'invalid step limit')
    from model_review import run_model
    steps, stopped = [], None
    reclaimed = workflow.reclaim_expired()
    for _ in range(max_steps):
        candidates = []
        for run in _runs(workflow):
            if run['state'] != 'active' or run['stage'] not in ADVISORY_STAGES:
                continue
            task = _tasks(workflow, run['id']).get(run['stage'])
            if task is not None and task['state'] == 'pending':
                candidates.append(run)
        if not candidates:
            stopped = 'no advisory stage pending'
            break
        run = candidates[0]
        try:
            packet = workflow.claim(run['id'])
            response = run_model(workflow, packet['task_id'], config)
            workflow.submit(packet['task_id'], response)
            steps.append(dict(run=run['id'], stage=run['stage'], task=packet['task_id'],
                              decision=response.get('decision'), state='submitted'))
        except (ValueError, KeyError) as error:
            stopped = f'{run["stage"]}: {error}'
            steps.append(dict(run=run['id'], stage=run['stage'], state='refused', error=str(error)))
            break
    release_ready = [row['id'] for row in workflow.l.rows(
        "SELECT id FROM workflow_runs WHERE state='active' AND stage IN ('approval','release')")]
    return dict(project=workflow.l.meta()['project'], steps=steps, reclaimed=reclaimed,
                stopped_reason=stopped, operator_gate_runs=release_ready,
                budget=workflow.budgets.state(),
                notice='Serial and synchronous. Approve and release manually; the model cannot.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db', required=True)
    parser.add_argument('cmd', choices=['frontier'])
    parser.add_argument('--limit', type=int, default=50)
    args = parser.parse_args()
    workflow = Workflow(args.db)
    try:
        print(dump(frontier(workflow, args.limit)))
    finally:
        workflow.close()


if __name__ == '__main__':
    main()
