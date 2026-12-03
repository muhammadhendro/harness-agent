import json
import unittest

from review_graph import ReviewGraph
from workflow import Workflow


class TestReviewGraph(unittest.TestCase):
    def setUp(self):
        self.workflow = Workflow(':memory:')
        self.addCleanup(self.workflow.close)
        self.ledger = self.workflow.l
        self.ledger.init('synthetic-demo', 'web', 'fixture only', ['app.invalid'])
        self.asset = self.ledger.asset('app.invalid', 'application')
        self.review = self.ledger.review(self.asset, 'Synthetic script inventory')
        self.quote = 'mode: observed'
        self.evidence = self.ledger.evidence(
            self.review, self.quote, 'supporting', 'Synthetic configuration excerpt',
        )
        self.graph = ReviewGraph(self.workflow)
        self.refs = [dict(evidence=self.evidence, quote=self.quote)]
        self.note = 'Reviewed the supplied synthetic configuration excerpt.'

    def candidate(self):
        return self.ledger.candidate(dict(
            review=self.review, title='Synthetic observation', category='Configuration',
            description='The supplied excerpt records a value.', author='operator', bindings=self.refs,
        ))

    def test_coverage_requires_exact_same_scenario_quote(self):
        with self.assertRaises(ValueError):
            self.graph.draft(self.review, [], self.note)
        with self.assertRaises(ValueError):
            self.graph.draft(self.review, [dict(evidence=self.evidence, quote='mode: changed')], self.note)
        other = self.ledger.review(self.asset, 'Other synthetic scenario')
        with self.assertRaises(ValueError):
            self.graph.draft(other, self.refs, self.note)
        self.assertEqual(self.ledger.get('reviews', self.review)['status'], 'not_tested')

    def test_coverage_attestation_is_retry_safe_and_scope_bound(self):
        draft = self.graph.draft(self.review, self.refs, self.note)
        first = self.graph.record(draft, 'fixture operator')
        self.assertEqual(self.graph.record(draft, 'fixture operator'), first)
        self.assertEqual(self.ledger.rows('SELECT COUNT(*) AS count FROM workflow_coverage_proofs')[0]['count'], 1)
        graph = self.graph.build(self.review)
        self.assertEqual(graph['coverage']['proof_state'], 'current')
        self.assertEqual(graph['coverage']['evidence_ids'], [self.evidence])
        self.assertNotIn(self.quote, json.dumps(graph))
        self.ledger.evidence(self.review, 'New synthetic evidence', 'supporting', 'Supplemental excerpt')
        self.assertEqual(self.graph.build(self.review)['coverage']['proof_state'], 'stale')
        with self.assertRaisesRegex(ValueError, 'stale'):
            self.graph.record(draft, 'fixture operator')

    def test_legacy_review_coverage_is_visible(self):
        self.ledger.coverage(self.review, 'reviewed', self.note)
        self.assertEqual(self.graph.build(self.review)['coverage']['proof_state'], 'legacy_reviewed')

    def test_unresolved_finding_is_visible_after_coverage_review(self):
        finding = self.candidate()
        self.graph.record(self.graph.draft(self.review, self.refs, self.note), 'fixture operator')
        graph = self.graph.build(self.review)
        self.assertEqual(graph['coverage']['open_candidates'], [finding])
        self.assertEqual(graph['candidates'][0]['review_state'], 'candidate')
        self.assertEqual(self.ledger.get('findings', finding)['state'], 'candidate')
        self.workflow.start(finding)
        self.assertEqual(self.graph.build(self.review)['coverage']['proof_state'], 'stale')

    def test_task_audit_keeps_superseded_attempt_digests(self):
        finding = self.candidate()
        run = self.workflow.start(finding, specialist='js')
        first = self.workflow.claim(run)
        self.workflow.recover(first['task_id'])
        second = self.workflow.claim(run)
        self.workflow.submit(second['task_id'], dict(
            role=second['role'], packet_digest=second['packet_digest'],
            decision='ready_for_validation', reason='The excerpt matches the observation.',
            limitations='Synthetic evidence only.', evidence_refs=self.refs,
        ))
        graph = self.graph.build(self.review)
        self.assertEqual(graph['candidates'][0]['run'], run)
        self.assertEqual(graph['bindings'][0]['evidence'], self.evidence)
        self.assertEqual([event['action'] for event in graph['audit']],
                         ['claimed', 'recovered', 'claimed', 'completed'])
        self.assertEqual([event['detail']['packet_digest'] for event in graph['audit']],
                         [first['packet_digest'], first['packet_digest'],
                          second['packet_digest'], second['packet_digest']])
        self.assertEqual(graph['candidates'][0]['stage'], 'validator')
        self.assertEqual(graph['audit'][-1]['detail']['decision'], 'ready_for_validation')

    def test_state_tracks_validation_and_operator_approval(self):
        run = self.workflow.start(self.candidate())
        for stage in ('validator', 'critic'):
            packet = self.workflow.claim(run)
            self.assertEqual(packet['stage'], stage)
            self.workflow.submit(packet['task_id'], dict(
                role=packet['role'], packet_digest=packet['packet_digest'],
                decision='validated', reason='Synthetic observation only.',
                limitations='Fixture.', evidence_ids=[self.evidence],
            ))
        self.assertEqual(self.graph.build(self.review)['candidates'][0]['review_state'], 'validated')
        packet = self.workflow.claim(run)
        self.workflow.submit(packet['task_id'], dict(
            role=packet['role'], packet_digest=packet['packet_digest'], severity='Informational',
            cvss_vector=None, impact='No impact established.', root_cause='Unknown.',
            recommendations='Review the configuration.', expected_secure_behavior='Conform to requirements.',
            justification='Fixture only.', mapping='Unassigned.', references='Unassigned.',
        ))
        self.workflow.operator(run, 'approval', 'fixture operator', 'Synthetic finding approved for reporting.')
        self.assertEqual(self.graph.build(self.review)['candidates'][0]['review_state'], 'approved')

    def test_authorization_comparison_is_evidence_bound(self):
        for kind in ('web', 'api'):
            with self.subTest(kind=kind):
                workflow = Workflow(':memory:')
                try:
                    ledger = workflow.l
                    ledger.init('synthetic-authz', kind, 'fixture only', ['app.invalid'])
                    asset = ledger.asset('app.invalid', kind)
                    review = ledger.review(asset, 'Synthetic access decision')
                    policy = 'Approved policy records expected decision: deny.'
                    decision = 'Fixture records observed decision: allow.'
                    baseline = ledger.evidence(review, policy, 'baseline', 'Synthetic policy')
                    observed = ledger.evidence(review, decision, 'supporting', 'Synthetic decision')
                    refs = [dict(evidence=baseline, quote=policy), dict(evidence=observed, quote=decision)]
                    finding = ledger.candidate(dict(
                        review=review, title='Synthetic policy comparison', category='Authorization',
                        description='Compare an approved policy and a recorded decision.',
                        author='operator', bindings=refs,
                    ))
                    if kind == 'api':
                        with self.assertRaisesRegex(ValueError, 'unavailable'):
                            workflow.start(finding, specialist='recon')
                    run = workflow.start(finding, specialist='authz')
                    packet = workflow.claim(run)
                    self.assertEqual((packet['stage'], packet['role']), ('authz_review', 'pentest-api'))
                    self.assertIn('comparison', packet['response_contract']['required'])
                    draft = dict(
                        role=packet['role'], packet_digest=packet['packet_digest'],
                        decision='ready_for_validation', reason='The fixture decisions differ.',
                        limitations='Synthetic data only.', evidence_refs=refs,
                        comparison=dict(
                            outcome='differs',
                            expected=dict(evidence=baseline, quote='expected decision: deny'),
                            observed=dict(evidence=observed, quote='observed decision: changed'),
                        ),
                    )
                    with self.assertRaisesRegex(ValueError, 'inside the bound evidence quote'):
                        workflow.submit(packet['task_id'], draft)
                    draft['comparison']['observed']['quote'] = 'observed decision: allow'
                    workflow.submit(packet['task_id'], draft)
                    graph = ReviewGraph(workflow).build(review)
                    self.assertEqual(graph['audit'][-1]['detail']['authorization_outcome'], 'differs')
                    self.assertEqual(graph['candidates'][0]['review_state'], 'candidate')
                    validator = workflow.claim(run)
                    self.assertEqual(validator['role'], 'pentest-validator')
                    self.assertEqual(validator['previous'], {})
                finally:
                    workflow.close()

    def test_authorization_missing_observation_stops_run(self):
        run = self.workflow.start(self.candidate(), specialist='authz')
        packet = self.workflow.claim(run)
        draft = dict(
            role=packet['role'], packet_digest=packet['packet_digest'],
            decision='ready_for_validation', reason='A decision record is required.',
            limitations='Only one artifact supplied.', evidence_refs=self.refs,
            comparison=dict(outcome='matches', expected=self.refs[0], observed=None),
        )
        with self.assertRaisesRegex(ValueError, 'requires both quotes'):
            self.workflow.submit(packet['task_id'], draft)
        draft['comparison']['outcome'] = 'needs_evidence'
        with self.assertRaisesRegex(ValueError, 'conflicts'):
            self.workflow.submit(packet['task_id'], draft)
        draft['decision'] = 'needs_evidence'
        self.workflow.submit(packet['task_id'], draft)
        self.assertEqual(self.workflow.row('workflow_runs', run)['state'], 'needs_review')
        with self.assertRaisesRegex(ValueError, 'run not active'):
            self.workflow.claim(run)


if __name__ == '__main__':
    unittest.main()
