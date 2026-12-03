import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from conductor import Conductor
from worker import run_workers
from workflow import ADVISORY_STAGES, Workflow

MODELS = {stage: 'model-' + stage for stage in ADVISORY_STAGES}
MODELS['critic'] = 'model-critic-distinct'
CONFIG = dict(endpoint='http://127.0.0.1:20128/v1/chat/completions',
              allow_sanitized_export=True, models=MODELS)


def fake_model(evidence, finding):
    def run(_workflow, task, _config):
        packet = json.loads(_workflow.row('workflow_tasks', task)['packet'])
        base = dict(role=packet['role'], packet_digest=packet['packet_digest'])
        stage = packet['stage']
        if stage in ('web_js', 'web_recon', 'authz_review', 'mobile_review',
                     'infra_review', 'code_review'):
            return dict(base, decision='ready_for_validation',
                        reason='The excerpt records the observation.',
                        limitations='Synthetic fixture.',
                        evidence_refs=[dict(evidence=evidence, quote='"id":42')])
        if stage in ('validator', 'critic'):
            return dict(base, decision='validated', reason='Supported.',
                        limitations='Synthetic.', evidence_ids=[evidence])
        if stage == 'risk':
            return dict(base, severity='High', cvss_vector='CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
                        impact='Disclosure.', root_cause='No tenant scoping.',
                        recommendations='Scope every read.', expected_secure_behavior='404.',
                        justification='Synthetic.', mapping='CWE-639', references='Unverified.')
        if stage == 'reporter':
            return dict(base, finding_id=finding, summary='Synthetic summary.')
        if stage == 'qa':
            return dict(base, draft_digest=packet['draft_digest'], decision='pass',
                        issues=[], reason='Consistent.')
        raise AssertionError(stage)
    return run


class WorkerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / 'ledger.db'
        workflow = Workflow(self.db)
        ledger = workflow.l
        ledger.init('EVIL', 'web', 'AUTH-EVIL-01', ['evil.id'])
        asset = ledger.asset('evil.id', 'application')
        self.review = ledger.review(asset, 'WSTG-ATHZ-01 object access')
        self.evidence = ledger.evidence(self.review, 'GET /api/users/42 -> 200 {"id":42}',
                                        'proof', 'Synthetic capture')
        self.finding = ledger.candidate(dict(
            review=self.review, title='Cross-tenant read', category='Authorization',
            description='Synthetic.', author='pentest-web',
            bindings=[dict(evidence=self.evidence, quote='"id":42')]))
        self.run = workflow.start(self.finding, specialist='js')
        workflow.budget(1_000_000, 100, intent_tokens=500_000, intent_calls=50)
        workflow.close()

    def test_workers_drain_specialist_then_review_chain(self):
        with patch('worker.run_model', fake_model(self.evidence, self.finding)):
            summary = run_workers(str(self.db), CONFIG, ('pentest-web-js', 'pentest-validator',
                                                         'pentest-critic', 'pentest-risk'),
                                  once=True)
        self.assertEqual([step['stage'] for step in summary['handled']],
                         ['web_js', 'validator', 'critic', 'risk'])
        self.assertEqual(summary['stopped_reason'], 'no pending task')
        self.assertEqual(len(summary['operator_gates']), 1)

    def test_worker_refusal_stops_by_default(self):
        def broken(_workflow, task, _config):
            packet = json.loads(_workflow.row('workflow_tasks', task)['packet'])
            return dict(role=packet['role'], packet_digest=packet['packet_digest'],
                        decision='ready_for_validation', reason='', limitations='',
                        evidence_refs=[])

        with patch('worker.run_model', broken):
            summary = run_workers(str(self.db), CONFIG, ('pentest-web-js',), once=True)
        self.assertEqual(summary['handled'], [])
        self.assertIn('web_js', summary['stopped_reason'])
        workflow = Workflow(self.db)
        try:
            task = workflow.l.rows('SELECT state FROM workflow_tasks WHERE stage=?', ('web_js',))[0]
            self.assertEqual(task['state'], 'claimed')
        finally:
            workflow.close()

    def test_worker_can_recover_and_continue(self):
        calls = {'n': 0}

        def flaky(_workflow, task, _config):
            calls['n'] += 1
            packet = json.loads(_workflow.row('workflow_tasks', task)['packet'])
            if calls['n'] == 1:
                return dict(role=packet['role'], packet_digest=packet['packet_digest'],
                            decision='ready_for_validation', reason='', limitations='',
                            evidence_refs=[])
            return fake_model(self.evidence, self.finding)(_workflow, task, _config)

        with patch('worker.run_model', flaky):
            summary = run_workers(str(self.db), CONFIG, ('pentest-web-js',), once=True,
                                  interval=0, stop_on_error=False)
        self.assertEqual([step['stage'] for step in summary['handled']], ['web_js'])
        workflow = Workflow(self.db)
        try:
            self.assertEqual(workflow.row('workflow_runs', self.run)['stage'], 'validator')
        finally:
            workflow.close()

    def test_unknown_role_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'unknown agent role'):
            run_workers(str(self.db), CONFIG, ('pentest-nobody',), once=True)

    def test_conductor_runs_until_the_gate(self):
        conductor = Conductor(str(self.db), 'EVIL')
        with patch('model_review.run_model', fake_model(self.evidence, self.finding)):
            result = conductor.run_until_gate(CONFIG, max_steps=10)
        self.assertEqual([step['stage'] for step in result['handled']],
                         ['web_js', 'validator', 'critic', 'risk'])
        self.assertEqual(len(result['operator_gates']), 1)
        self.assertIn('gate', result['notice'])


if __name__ == '__main__':
    unittest.main()
