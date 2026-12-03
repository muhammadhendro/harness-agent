import asyncio
import json
import unittest
import urllib.parse

from agent_mcp import build_workflow
from agent_tools import AgentSession, OPERATOR_ONLY
from workflow import Workflow


def packet_response(packet, **overrides):
    document = dict(role=packet['role'], packet_digest=packet['packet_digest'])
    document.update(overrides)
    return document


class SessionTest(unittest.TestCase):
    def setUp(self):
        self.workflow = Workflow(':memory:')
        self.addCleanup(self.workflow.close)
        self.ledger = self.workflow.l
        self.ledger.init('synthetic', 'web', 'fixture only', ['app.invalid'])
        asset = self.ledger.asset('app.invalid', 'application')
        self.review = self.ledger.review(asset, 'Synthetic scenario')
        self.evidence = self.ledger.evidence(self.review, 'observed value', 'supporting', 'Synthetic')
        self.finding = self.ledger.candidate(dict(
            review=self.review, title='Synthetic finding', category='Configuration',
            description='Synthetic only.', author='pentest-web',
            bindings=[dict(evidence=self.evidence, quote='observed')]))
        self.run = self.workflow.start(self.finding)
        self.validator = AgentSession(':memory:', 'pentest-validator', workflow=self.workflow)

    def test_claim_is_role_bound_and_idempotent(self):
        packet = self.validator.claim()
        self.assertEqual((packet['stage'], packet['role']), ('validator', 'pentest-validator'))
        self.assertFalse(packet['already_claimed'])
        again = self.validator.claim()
        self.assertTrue(again['already_claimed'])
        self.assertEqual(again['task_id'], packet['task_id'])
        critic = AgentSession(':memory:', 'pentest-critic', workflow=self.workflow)
        self.assertFalse(critic.claim()['claimed'])

    def test_next_actions_are_filtered_by_role(self):
        document = self.validator.next_actions()
        self.assertTrue(all(item.get('role') == 'pentest-validator' for item in document['items']))
        self.assertGreaterEqual(document['counts']['coverage_gap'], 1)

    def test_submit_validates_like_the_operator_path(self):
        packet = self.validator.claim()
        with self.assertRaisesRegex(ValueError, 'missing/empty fields'):
            self.validator.submit(packet_response(packet, decision='validated', reason='',
                                                  limitations='', evidence_ids=[self.evidence]))
        with self.assertRaisesRegex(ValueError, 'all bound IDs'):
            self.validator.submit(packet_response(packet, decision='validated', reason='ok',
                                                  limitations='synthetic', evidence_ids=[]))
        self.validator.submit(json.dumps(packet_response(
            packet, decision='validated', reason='Supported.', limitations='Synthetic.',
            evidence_ids=[self.evidence])))
        self.assertEqual(self.workflow.row('workflow_runs', self.run)['stage'], 'critic')

    def test_submit_rejects_a_foreign_packet(self):
        packet = self.validator.claim()
        critic = AgentSession(':memory:', 'pentest-critic', workflow=self.workflow)
        with self.assertRaisesRegex(ValueError, 'another role'):
            critic.submit(packet_response(packet, decision='validated', reason='ok',
                                          limitations='x', evidence_ids=[self.evidence]),
                          task_id=packet['task_id'])

    def test_submit_requires_a_claim(self):
        with self.assertRaisesRegex(ValueError, 'claim a packet'):
            self.validator.submit({'role': 'pentest-validator'})

    def test_coverage_records_the_worker(self):
        result = self.validator.record_coverage(self.review, 'https://app.invalid/',
                                                'injection', 'no_issue_found',
                                                evidence=self.evidence)
        self.assertEqual(result['status'], 'recorded')
        rows = self.ledger.rows('SELECT worker FROM coverage_ledger')
        self.assertEqual(rows[0]['worker'], 'pentest-validator')

    def test_heartbeat_extends_the_lease(self):
        packet = self.validator.claim()
        document = self.validator.heartbeat()
        self.assertEqual(document['task'], packet['task_id'])

    def test_no_operator_path_exists(self):
        for name in OPERATOR_ONLY:
            self.assertFalse(hasattr(self.validator, name), name)

    def test_unknown_role_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'unknown agent role'):
            AgentSession(':memory:', 'pentest-approver', workflow=self.workflow)


class McpTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        from pathlib import Path
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.Path = Path

    def prepare(self, name='server.db', project='synthetic'):
        db = self.Path(self.tmp.name) / name
        workflow = Workflow(db)
        ledger = workflow.l
        ledger.init(project, 'web', 'fixture only', ['app.invalid'])
        asset = ledger.asset('app.invalid', 'application')
        review = ledger.review(asset, 'Synthetic scenario')
        evidence = ledger.evidence(review, 'observed', 'supporting', 'Synthetic')
        finding = ledger.candidate(dict(
            review=review, title='Synthetic finding', category='Configuration',
            description='Synthetic only.', author='pentest-web',
            bindings=[dict(evidence=evidence, quote='observed')]))
        run = workflow.start(finding)
        workflow.close()
        return db, run, evidence

    def test_tool_surface_and_submission(self):
        db, run, evidence = self.prepare()
        server = build_workflow(str(db), 'pentest-validator', 'synthetic')
        names = {tool.name for tool in asyncio.run(server.list_tools())}
        self.assertEqual(names, {'next_actions', 'claim_packet', 'heartbeat',
                                 'submit_result', 'record_coverage', 'status'})
        self.assertNotIn('approve', names)
        self.assertNotIn('release', names)
        claim = asyncio.run(server.call_tool('claim_packet', {}))
        packet = json.loads(claim.content[0].text)
        self.assertEqual(packet['role'], 'pentest-validator')
        result = asyncio.run(server.call_tool('submit_result', {'result': json.dumps({
            'role': packet['role'], 'packet_digest': packet['packet_digest'],
            'decision': 'validated', 'reason': 'Supported.', 'limitations': 'Synthetic.',
            'evidence_ids': [evidence],
        })}))
        self.assertTrue(json.loads(result.content[0].text)['submitted'])
        workflow = Workflow(db)
        try:
            self.assertEqual(workflow.row('workflow_runs', run)['stage'], 'critic')
        finally:
            workflow.close()

    def test_project_binding(self):
        db, _, _ = self.prepare('other.db', project='other')
        with self.assertRaisesRegex(ValueError, 'another project'):
            build_workflow(str(db), 'pentest-validator', 'synthetic')


if __name__ == '__main__':
    unittest.main()
