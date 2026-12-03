"""Chat conductor: orchestrate one engagement from a single Hermes session.

The conductor is the supervisor profile in `--conductor` mode. It reads the
workspace, starts runs, dispatches model stages, records coverage, publishes and
writes the report. Approval and release are exposed only when the operator
enables chat approval, and then only with the operator's own confirmation
phrase: the phrase is read from the environment, never stored, and must be typed
by the human in the conversation.

Everything here is the same code path the operator CLI uses; the conductor adds
no privilege the CLI does not have.
"""
import json
import os

from core import nonempty, require
from orchestrator import dispatch as dispatch_stages, frontier
from workflow import Workflow, safe_write

PHRASE_ENV = 'HARNESS_APPROVAL_PHRASE'


class Conductor:
    def __init__(self, db, project, allow_approval=False, phrase_env=PHRASE_ENV):
        self.db = db
        self.project = project
        self.allow_approval = allow_approval
        self.phrase_env = phrase_env

    def _workflow(self):
        return Workflow(self.db)

    def engagement_status(self, limit=20):
        workflow = self._workflow()
        try:
            meta = workflow.l.meta()
            require(meta['project'] == self.project, 'ledger belongs to another project')
            plan = frontier(workflow, limit=limit)
            document = workflow.status()
            return dict(
                project=meta['project'], kind=meta['kind'],
                authorization=meta['authorization'], scope=meta['scope'],
                runs=document['runs'], tasks=document['tasks'],
                coverage=document['coverage_ledger'],
                budget=document['budget_state'],
                next_actions=plan['items'], counts=plan['counts'],
                approval='chat' if self.allow_approval else 'operator CLI',
                notice='An unexamined risk class is not clean; approving does not change that.',
            )
        finally:
            workflow.close()

    def start_review(self, finding, specialists=()):
        workflow = self._workflow()
        try:
            run = workflow.start(finding, specialist=list(specialists) or None)
            packet = workflow.l.rows(
                'SELECT stage, state FROM workflow_tasks WHERE run=? ORDER BY rowid', (run,))
            return dict(run=run, stage=workflow.row('workflow_runs', run)['stage'],
                        queued=[dict(stage=row['stage'], state=row['state']) for row in packet])
        finally:
            workflow.close()

    def dispatch(self, config, max_steps=8):
        require(isinstance(config, dict), 'model config object required')
        workflow = self._workflow()
        try:
            return dispatch_stages(workflow, config, max_steps=max_steps)
        finally:
            workflow.close()

    def run_until_gate(self, config, max_steps=20):
        """Advance every advisory stage (specialist included) until a gate or a refusal."""
        require(isinstance(config, dict), 'model config object required')
        result = self.dispatch(config, max_steps)
        handled = [dict(stage=step['stage'], state=step.get('state'),
                        decision=step.get('decision')) for step in result.get('steps', [])]
        gates = result.get('operator_gate_runs', [])
        return dict(handled=handled, stopped_reason=result.get('stopped_reason'),
                    operator_gates=gates, reclaimed=result.get('reclaimed'),
                    budget=result.get('budget'),
                    notice=('Approval gate reached; ask the operator.' if gates
                            else 'No gate reached; inspect the last refusal.'))

    def record_coverage(self, review, surface, risk_area, outcome,
                        evidence='', reason=''):
        workflow = self._workflow()
        try:
            return workflow.coverage.record(review, surface, risk_area, outcome,
                                            evidence=evidence, reason=reason,
                                            worker='conductor')
        finally:
            workflow.close()

    def publish(self, path):
        workflow = self._workflow()
        try:
            document = workflow.publish()
            safe_write(path, json.dumps(document, ensure_ascii=False, indent=2))
            return dict(published=path, counts={kind: len(document[kind])
                                                for kind in ('assets', 'reviews', 'findings', 'evidence')},
                        coverage=document['coverage_ledger']['gaps'])
        finally:
            workflow.close()

    def report(self, run, path):
        workflow = self._workflow()
        try:
            text = workflow.report(run)
            safe_write(path, text)
            return dict(report=path, chars=len(text), preview=text[:1200])
        finally:
            workflow.close()

    def reclaim(self):
        workflow = self._workflow()
        try:
            return dict(reclaimed=workflow.reclaim_expired())
        finally:
            workflow.close()

    def retest(self, run, evidence, outcome, note):
        workflow = self._workflow()
        try:
            return dict(retest=workflow.retest(run, evidence, outcome, 'conductor', note))
        finally:
            workflow.close()

    def _confirm(self, confirm):
        require(self.allow_approval,
                'chat approval is disabled; run workflow.py approve/release from the operator shell')
        phrase = os.environ.get(self.phrase_env, '')
        require(phrase, f'set {self.phrase_env} in the operator environment to approve from chat')
        require(nonempty(confirm) and confirm == phrase,
                'confirmation phrase does not match the operator phrase')

    def approve(self, run, note, confirm):
        self._confirm(confirm)
        workflow = self._workflow()
        try:
            workflow.operator(run, 'approval', 'operator-chat', note)
            return dict(approved=run, note=note)
        finally:
            workflow.close()

    def release(self, run, note, confirm):
        self._confirm(confirm)
        workflow = self._workflow()
        try:
            require(type(note) is str and note.strip(), 'release note required')
            workflow.operator(run, 'release', 'operator-chat', note)
            return dict(released=run, note=note)
        finally:
            workflow.close()
