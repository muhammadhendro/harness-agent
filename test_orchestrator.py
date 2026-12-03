import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from orchestrator import dispatch, frontier
from workflow import Workflow


class TestFrontier(unittest.TestCase):
    def setUp(self):
        self.workflow = Workflow(':memory:')
        self.addCleanup(self.workflow.close)
        self.ledger = self.workflow.l
        self.ledger.init('synthetic', 'web', 'fixture only', ['app.invalid', 'second.invalid'])
        self.asset = self.ledger.asset('app.invalid', 'application')
        self.review = self.ledger.review(self.asset, 'Synthetic scenario')
        self.evidence = self.ledger.evidence(self.review, 'observed value', 'supporting', 'Synthetic')
        self.finding = self.candidate('Synthetic finding')

    def candidate(self, title):
        return self.ledger.candidate(dict(
            review=self.review, title=title, category='Configuration',
            description='Synthetic only.', author='pentest-web',
            bindings=[dict(evidence=self.evidence, quote='observed')]))

    def test_candidate_and_gaps_are_listed(self):
        document = frontier(self.workflow)
        kinds = [item['kind'] for item in document['items']]
        self.assertIn('candidate', kinds)
        self.assertIn('coverage_gap', kinds)
        gaps = [item for item in document['items'] if item['kind'] == 'coverage_gap']
        self.assertEqual(gaps[0]['priority'], 50)
        self.assertIn('injection', [item['risk_area'] for item in gaps])
        self.assertEqual(document['total'], len(document['items']))

    def test_model_and_specialist_stages_are_distinguished(self):
        run = self.workflow.start(self.finding)
        item = [row for row in frontier(self.workflow)['items'] if row.get('run') == run][0]
        self.assertEqual((item['kind'], item['stage'], item['role']),
                         ('run_stage', 'validator', 'pentest-validator'))
        self.assertEqual(item['action'], 'claim and run the advisory model')
        packet = self.workflow.claim(run)
        claimed = [row for row in frontier(self.workflow)['items'] if row.get('run') == run][0]
        self.assertEqual(claimed['action'], 'submit or recover')
        self.assertTrue(claimed['lease_until'])
        self.workflow.recover(packet['task_id'])

    def test_operator_gate_is_visible(self):
        run = self.workflow.start(self.finding)
        for stage, payload in (('validator', dict(decision='validated', reason='r', limitations='l',
                                                  evidence_ids=[self.evidence])),
                               ('critic', dict(decision='validated', reason='r', limitations='l',
                                               evidence_ids=[self.evidence])),
                               ('risk', dict(severity='Informational', cvss_vector=None, impact='i',
                                             root_cause='r', recommendations='r',
                                             expected_secure_behavior='e', justification='j',
                                             mapping='m', references='r'))):
            packet = self.workflow.claim(run)
            self.assertEqual(packet['stage'], stage)
            self.workflow.submit(packet['task_id'], dict(role=packet['role'],
                                                         packet_digest=packet['packet_digest'], **payload))
        item = [row for row in frontier(self.workflow)['items'] if row.get('run') == run][0]
        self.assertEqual(item['kind'], 'operator_gate')
        self.assertEqual(item['priority'], 90)

    def test_expired_lease_outranks_other_work(self):
        run = self.workflow.start(self.finding, specialist='js')
        packet = self.workflow.claim(run)
        past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        self.workflow.db.execute('UPDATE workflow_tasks SET lease_until=? WHERE id=?',
                                 (past, packet['task_id']))
        self.workflow.db.commit()
        item = frontier(self.workflow)['items'][0]
        self.assertEqual(item['kind'], 'reclaim')
        self.assertEqual(item['priority'], 100)
        self.assertEqual(self.workflow.reclaim_expired(), [packet['task_id']])
        self.assertEqual(self.workflow.row('workflow_tasks', packet['task_id'])['state'], 'pending')

    def test_reclaim_leaves_live_leases_alone(self):
        run = self.workflow.start(self.finding)
        packet = self.workflow.claim(run, lease_seconds=600)
        self.assertEqual(self.workflow.reclaim_expired(), [])
        extended = self.workflow.heartbeat(packet['task_id'], 1200)
        self.assertEqual(self.workflow.row('workflow_tasks', packet['task_id'])['lease_until'],
                         extended['lease_until'])
        with self.assertRaisesRegex(ValueError, 'invalid lease'):
            self.workflow.claim(run, lease_seconds=5)


class TestDispatch(unittest.TestCase):
    def setUp(self):
        self.workflow = Workflow(':memory:')
        self.addCleanup(self.workflow.close)
        self.ledger = self.workflow.l
        self.ledger.init('synthetic', 'web', 'fixture only', ['app.invalid'])
        asset = self.ledger.asset('app.invalid', 'application')
        review = self.ledger.review(asset, 'Synthetic scenario')
        self.evidence = self.ledger.evidence(review, 'observed', 'supporting', 'Synthetic')
        self.finding = self.ledger.candidate(dict(
            review=review, title='Synthetic finding', category='Configuration',
            description='Synthetic only.', author='pentest-web',
            bindings=[dict(evidence=self.evidence, quote='observed')]))

    def fake_model(self, _workflow, task, _config):
        packet = json.loads(_workflow.row('workflow_tasks', task)['packet'])
        base = dict(role=packet['role'], packet_digest=packet['packet_digest'])
        if packet['stage'] in ('validator', 'critic'):
            return dict(base, decision='validated', reason='Synthetic support.',
                        limitations='Synthetic.', evidence_ids=[self.evidence])
        if packet['stage'] == 'risk':
            return dict(base, severity='Informational', cvss_vector=None, impact='None.',
                        root_cause='Unknown.', recommendations='Review.',
                        expected_secure_behavior='Conform.', justification='Fixture.',
                        mapping='Unassigned.', references='Unassigned.')
        raise AssertionError('unexpected stage ' + packet['stage'])

    def test_dispatch_walks_the_model_stages_and_stops_at_the_gate(self):
        self.workflow.start(self.finding)
        with patch('model_review.run_model', self.fake_model):
            result = dispatch(self.workflow, {}, max_steps=5)
        self.assertEqual([step['stage'] for step in result['steps']],
                         ['validator', 'critic', 'risk'])
        self.assertEqual(result['stopped_reason'], 'no advisory stage pending')
        self.assertEqual(len(result['operator_gate_runs']), 1)
        self.assertEqual(result['steps'][0]['decision'], 'validated')

    def test_dispatch_stops_on_a_refusal(self):
        self.workflow.start(self.finding)

        def refuse(_workflow, task, _config):
            packet = json.loads(_workflow.row('workflow_tasks', task)['packet'])
            return dict(role=packet['role'], packet_digest=packet['packet_digest'],
                        decision='validated', reason='', limitations='', evidence_ids=[])

        with patch('model_review.run_model', refuse):
            result = dispatch(self.workflow, {}, max_steps=3)
        self.assertEqual(result['steps'][0]['state'], 'refused')
        self.assertIn('validator', result['stopped_reason'])
        run = self.workflow.status()['runs'][0]
        self.assertEqual(run['stage'], 'validator')
        self.assertEqual(self.workflow.status()['tasks'][0]['state'], 'claimed')

    def test_dispatch_requires_a_step_limit(self):
        with self.assertRaisesRegex(ValueError, 'invalid step limit'):
            dispatch(self.workflow, {}, max_steps=0)


if __name__ == '__main__':
    unittest.main()
