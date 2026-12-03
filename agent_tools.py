"""Agent-facing workflow tools: claim a packet, submit a result, report coverage.

Bound to one profile role. There is deliberately no approve, release, retest,
budget or publish function: those stay operator-only in the CLI. Every call goes
through the same validation as the manual path, so a model cannot bypass the
packet digest, role eligibility or evidence checks.

The session owns no long-lived SQLite connection: MCP tool calls run on a worker
thread, so each operation opens and closes its own `Workflow`.
"""
import json
from contextlib import contextmanager

from core import require
from workflow import MODEL_STAGES, SPECIALIST_STAGES, Workflow

ROLE_STAGES = {role: stage for stage, role in SPECIALIST_STAGES.items()}
ROLE_STAGES.update({'pentest-' + stage: stage for stage in MODEL_STAGES})
AGENT_ROLES = tuple(ROLE_STAGES)
OPERATOR_ONLY = ('approve', 'release', 'retest', 'budget', 'publish', 'recover', 'reclaim')


class AgentSession:
    def __init__(self, db, role, lease_seconds=900, workflow=None):
        require(role in ROLE_STAGES, 'unknown agent role')
        self.role = role
        self.stage = ROLE_STAGES[role]
        self.lease_seconds = lease_seconds
        self.db = db if workflow is None else None
        self.workflow = workflow
        self.last_task = None

    @contextmanager
    def _open(self):
        if self.workflow is not None:
            yield self.workflow
            return
        workflow = Workflow(self.db)
        try:
            yield workflow
        finally:
            workflow.close()

    def close(self):
        """No-op: connections are opened per call, so there is nothing to release."""

    def project(self):
        with self._open() as workflow:
            return workflow.l.meta()['project']

    def _active(self, workflow):
        return workflow.l.rows(
            """SELECT r.id, r.finding, r.state, r.stage, f.title
               FROM workflow_runs r JOIN findings f ON f.id=r.finding
               WHERE r.state='active' AND r.stage=? ORDER BY r.created, r.id""", (self.stage,))

    def claim(self):
        with self._open() as workflow:
            for run in self._active(workflow):
                task = workflow.l.rows(
                    'SELECT id,state,packet FROM workflow_tasks WHERE run=? AND stage=?',
                    (run['id'], self.stage))
                if not task:
                    continue
                task = task[0]
                if task['state'] == 'claimed' and task['packet']:
                    packet = json.loads(task['packet'])
                    if packet.get('role') == self.role:
                        self.last_task = task['id']
                        return dict(packet, already_claimed=True)
                if task['state'] != 'pending':
                    continue
                packet = workflow.claim(run['id'], lease_seconds=self.lease_seconds)
                self.last_task = packet['task_id']
                return dict(packet, already_claimed=False)
        return dict(claimed=False, role=self.role, stage=self.stage,
                    reason='no pending task for this role; the run may be at an operator gate')

    def submit(self, result, task_id=''):
        task_id = task_id or self.last_task
        require(task_id, 'claim a packet before submitting')
        with self._open() as workflow:
            row = workflow.row('workflow_tasks', task_id)
            packet = json.loads(row['packet']) if row['packet'] else {}
            require(packet.get('role') == self.role, 'packet belongs to another role')
            require(row['state'] == 'claimed', 'task is not claimed by this session')
            document = result if isinstance(result, dict) else json.loads(result)
            require(isinstance(document, dict), 'result must be a JSON object')
            workflow.submit(task_id, document)
        self.last_task = None
        return dict(submitted=True, task=task_id, stage=row['stage'],
                    decision=document.get('decision'))

    def heartbeat(self):
        require(self.last_task, 'no claimed task')
        with self._open() as workflow:
            return workflow.heartbeat(self.last_task, self.lease_seconds)

    def next_actions(self, limit=10):
        from orchestrator import frontier
        with self._open() as workflow:
            document = frontier(workflow, limit=limit)
        mine = [item for item in document['items'] if item.get('role') == self.role]
        return dict(role=self.role, stage=self.stage, items=mine,
                    total=document['total'], counts=document['counts'],
                    operator_gates=document['counts'].get('operator_gate', 0),
                    coverage_gaps=document['coverage_gaps'])

    def record_coverage(self, review, surface, risk_area, outcome,
                        evidence='', reason=''):
        with self._open() as workflow:
            return workflow.coverage.record(review, surface, risk_area, outcome,
                                            evidence=evidence, reason=reason,
                                            worker=self.role)

    def status(self):
        with self._open() as workflow:
            document = workflow.status()
        return dict(project=document['project'], role=self.role, stage=self.stage,
                    runs=document['runs'], tasks=[task for task in document['tasks']
                                                  if task['stage'] == self.stage],
                    coverage_ledger=document['coverage_ledger'],
                    budget=document['budget_state'])
