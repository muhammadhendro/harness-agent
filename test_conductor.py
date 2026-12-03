import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from unittest.mock import patch

from conductor import Conductor
from conductor_mcp import build_conductor
from core import Ledger
from workflow import Workflow


def fake_model(evidence, finding):
    def run(_workflow, task, _config):
        packet = json.loads(_workflow.row('workflow_tasks', task)['packet'])
        base = dict(role=packet['role'], packet_digest=packet['packet_digest'])
        stage = packet['stage']
        if stage in ('validator', 'critic'):
            return dict(base, decision='validated', reason='Synthetic support.',
                        limitations='Synthetic.', evidence_ids=[evidence])
        if stage == 'risk':
            return dict(base, severity='High', cvss_vector='CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
                        impact='Disclosure.', root_cause='No tenant scoping.',
                        recommendations='Scope every read.', expected_secure_behavior='404 outside tenant.',
                        justification='Synthetic.', mapping='CWE-639', references='Unverified.')
        if stage == 'reporter':
            return dict(base, finding_id=finding, summary='Synthetic summary.')
        if stage == 'qa':
            return dict(base, draft_digest=packet['draft_digest'], decision='pass',
                        issues=[], reason='Consistent.')
        raise AssertionError(stage)
    return run


class ConductorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.db = self.dir / 'ledger.db'
        workflow = Workflow(self.db)
        ledger = workflow.l
        ledger.init('EVIL', 'web', 'AUTH-EVIL-01', ['evil.id'])
        asset = ledger.asset('evil.id', 'application')
        self.review = ledger.review(asset, 'WSTG-ATHZ-01 object access')
        self.evidence = ledger.evidence(self.review, 'GET /api/users/42 -> 200 {"id":42}',
                                        'proof', 'Synthetic capture')
        self.finding = ledger.candidate(dict(
            review=self.review, title='Cross-tenant read', category='Authorization',
            description='Synthetic only.', author='pentest-web',
            bindings=[dict(evidence=self.evidence, quote='"id":42')]))
        self.run = workflow.start(self.finding)
        workflow.close()
        self.conductor = Conductor(str(self.db), 'EVIL')

    def test_status_reports_scope_gates_and_next_actions(self):
        document = self.conductor.engagement_status()
        self.assertEqual(document['project'], 'EVIL')
        self.assertEqual(document['scope'], ['evil.id'])
        self.assertEqual(document['approval'], 'operator CLI')
        self.assertTrue(document['next_actions'])
        self.assertIn('not clean', document['notice'])

    def test_start_review_queues_specialists(self):
        workflow = Workflow(self.db)
        try:
            second = workflow.l.candidate(dict(
                review=self.review, title='Second finding', category='Configuration',
                description='Synthetic.', author='pentest-web',
                bindings=[dict(evidence=self.evidence, quote='"id":42')]))
        finally:
            workflow.close()
        result = self.conductor.start_review(second, ('js',))
        self.assertEqual(result['stage'], 'web_js')
        self.assertEqual([row['stage'] for row in result['queued']], ['web_js'])

    def test_dispatch_advances_and_stops_at_the_gate(self):
        with patch('model_review.run_model', fake_model(self.evidence, self.finding)):
            result = self.conductor.dispatch({}, max_steps=5)
        self.assertEqual([step['stage'] for step in result['steps']],
                         ['validator', 'critic', 'risk'])
        self.assertEqual(len(result['operator_gate_runs']), 1)

    def test_report_requires_release_then_writes_the_file(self):
        with patch('model_review.run_model', fake_model(self.evidence, self.finding)):
            self.conductor.dispatch({}, max_steps=3)
        with self.assertRaisesRegex(ValueError, 'not released'):
            self.conductor.report(self.run, str(self.dir / 'report.md'))
        with mock.patch.dict(os.environ, {'HARNESS_APPROVAL_PHRASE': 'CONFIRM-7'}):
            chat = Conductor(str(self.db), 'EVIL', allow_approval=True)
            chat.approve(self.run, 'Reviewed candidate, evidence and risk', 'CONFIRM-7')
            with patch('model_review.run_model', fake_model(self.evidence, self.finding)):
                chat.dispatch({}, max_steps=2)
            chat.release(self.run, 'Reviewed QA-passed draft', 'CONFIRM-7')
        result = self.conductor.report(self.run, str(self.dir / 'report.md'))
        self.assertTrue((self.dir / 'report.md').exists())
        self.assertIn('Coverage (scenario)', result['preview'])

    def test_coverage_and_publish(self):
        record = self.conductor.record_coverage(self.review, 'https://evil.id/api/users/42',
                                                'access-control', 'reported',
                                                evidence=self.evidence)
        self.assertEqual(record['status'], 'recorded')
        published = self.conductor.publish(str(self.dir / 'snapshot.json'))
        self.assertTrue((self.dir / 'snapshot.json').exists())
        document = json.loads((self.dir / 'snapshot.json').read_text(encoding='utf-8'))
        self.assertNotIn('body', document['evidence'][0])
        self.assertEqual(published['coverage'], 8)

    def test_chat_approval_is_disabled_by_default(self):
        with self.assertRaisesRegex(ValueError, 'chat approval is disabled'):
            self.conductor.approve(self.run, 'note', 'anything')

    def test_chat_approval_requires_the_operator_phrase(self):
        with patch('model_review.run_model', fake_model(self.evidence, self.finding)):
            self.conductor.dispatch({}, max_steps=3)
        chat = Conductor(str(self.db), 'EVIL', allow_approval=True)
        with mock.patch.dict(os.environ, {'HARNESS_APPROVAL_PHRASE': 'CONFIRM-7'}):
            with self.assertRaisesRegex(ValueError, 'does not match'):
                chat.approve(self.run, 'note', 'CONFIRM-6')
            chat.approve(self.run, 'Reviewed candidate and evidence', 'CONFIRM-7')
        workflow = Workflow(self.db)
        try:
            self.assertEqual(workflow.row('workflow_runs', self.run)['stage'], 'reporter')
            approval = workflow.l.rows(
                "SELECT result FROM workflow_tasks WHERE run=? AND stage='approval'", (self.run,))[0]
            self.assertIn('operator-chat', approval['result'])
        finally:
            workflow.close()

    def test_phrase_missing_from_environment(self):
        chat = Conductor(str(self.db), 'EVIL', allow_approval=True)
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, 'set HARNESS_APPROVAL_PHRASE'):
                chat.approve(self.run, 'note', 'anything')

    def test_project_binding(self):
        with self.assertRaisesRegex(ValueError, 'another project'):
            build_conductor(str(self.db), 'OTHER')


class ConductorMcpTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / 'ledger.db'
        workflow = Workflow(self.db)
        workflow.l.init('EVIL', 'web', 'AUTH-EVIL-01', ['evil.id'])
        workflow.close()
        import asyncio
        self.asyncio = asyncio

    def tools(self, **kwargs):
        server = build_conductor(str(self.db), 'EVIL', **kwargs)
        return {tool.name for tool in self.asyncio.run(server.list_tools())}

    def test_surface_without_approval(self):
        names = self.tools()
        self.assertEqual(names, {'engagement_status', 'start_review', 'dispatch_stages',
                                 'run_until_gate', 'record_coverage', 'publish_snapshot',
                                 'write_report', 'reclaim_expired', 'record_retest'})

    def test_surface_with_chat_approval(self):
        names = self.tools(allow_approval=True)
        self.assertIn('approve_run', names)
        self.assertIn('release_run', names)


if __name__ == '__main__':
    unittest.main()
