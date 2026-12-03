import tempfile, unittest
from pathlib import Path

from core import Ledger
from workflow import SCHEMA as WORKFLOW_SCHEMA
from coverage_ledger import (COVERAGE_LEDGER_SCHEMA, CoverageStore, build_ledger,
                             completeness_for, mandatory_classes, normalize_field,
                             section)


class TestNormalize(unittest.TestCase):
    def test_folds_controls_and_whitespace(self):
        self.assertEqual(normalize_field('a\nb\tc\u2028d  e '), 'a b c d e')
        self.assertEqual(normalize_field(None), '')

    def test_catalog_is_per_kind(self):
        self.assertIn('injection', mandatory_classes('web'))
        self.assertIn('object-level-authorization', mandatory_classes('api'))
        self.assertEqual(mandatory_classes('unknown'), [])
        self.assertFalse([name for name in mandatory_classes('web') if name.startswith('_')])


class TestBuild(unittest.TestCase):
    def test_gap_sources(self):
        entries = [
            dict(surface='a', risk_area='injection', outcome='no_issue_found', evidence='', reason=''),
            dict(surface='b', risk_area='ssrf', outcome='ruled_out', evidence='', reason=''),
            dict(surface='c', risk_area='xss', outcome='needs_follow_up', evidence='EVD-1', reason='r'),
        ]
        document = build_ledger(entries, ['injection', 'ssrf', 'exposed'])
        kinds = [gap['kind'] for gap in document['gaps']]
        self.assertEqual(kinds[0], 'unrecorded_risk_class')
        self.assertEqual(document['unexamined'], ['exposed'])
        self.assertIn('missing_evidence', kinds)
        self.assertIn('missing_reason', kinds)
        self.assertIn('needs_follow_up', kinds)
        self.assertEqual(document['counts']['needs_follow_up'], 1)

    def test_unexamined_is_never_clean(self):
        document = build_ledger([], ['injection'])
        self.assertEqual(document['unexamined'], ['injection'])
        self.assertEqual(document['gaps'][0]['kind'], 'unrecorded_risk_class')

    def test_completeness_always_carries_a_caveat(self):
        self.assertTrue(completeness_for('reviewed', 'released', [])['complete'])
        self.assertIn('not clean', completeness_for('reviewed', 'released', [])['caveat'])
        for review_status, run_state, state in (
                ('not_tested', None, 'in_progress'),
                ('not_applicable', None, 'not_applicable'),
                ('not_tested', 'rejected', 'aborted'),
                ('reviewed', 'released', 'incomplete'),
                ('reviewed', None, 'incomplete')):
            document = completeness_for(review_status, run_state, [dict(kind='missing_reason')])
            self.assertEqual(document['state'], state)
            self.assertFalse(document['complete'])
            self.assertTrue(document['caveat'])


class TestStore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ledger = Ledger(Path(self.tmp.name) / 'ledger.db')
        self.addCleanup(self.ledger.close)
        self.ledger.db.executescript(COVERAGE_LEDGER_SCHEMA)
        self.ledger.init('synthetic', 'web', 'fixture only', ['app.invalid'])
        asset = self.ledger.asset('app.invalid', 'application')
        self.review = self.ledger.review(asset, 'Synthetic scenario')
        self.evidence = self.ledger.evidence(self.review, 'observed value', 'supporting', 'Synthetic excerpt')
        self.store = CoverageStore(self.ledger)

    def test_record_returns_gap_warning(self):
        result = self.store.record(self.review, 'https://app.invalid/', 'Injection', 'no_issue_found')
        self.assertEqual(result['status'], 'recorded_with_gap')
        self.assertEqual(result['gaps'][0]['kind'], 'missing_evidence')
        self.assertEqual(result['entry']['risk_area'], 'injection')
        result = self.store.record(self.review, 'https://app.invalid/', 'injection', 'no_issue_found',
                                   evidence=self.evidence)
        self.assertEqual(result['status'], 'recorded')

    def test_upsert_keeps_history(self):
        self.store.record(self.review, 'surface', 'injection', 'reported')
        self.store.record(self.review, 'surface', 'injection', 'ruled_out', reason='tested twice')
        rows = self.ledger.rows('SELECT * FROM coverage_ledger')
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['outcome'], 'ruled_out')
        self.assertEqual(len(self.ledger.rows('SELECT * FROM coverage_ledger_history')), 2)
        self.assertEqual(len(self.ledger.rows("SELECT * FROM events WHERE action='coverage_entry'")), 2)

    def test_rejects_bad_input(self):
        with self.assertRaisesRegex(ValueError, 'outcome must be'):
            self.store.record(self.review, 's', 'injection', 'probably_fine')
        with self.assertRaisesRegex(ValueError, 'surface and risk area'):
            self.store.record(self.review, ' ', 'injection', 'reported')
        with self.assertRaisesRegex(ValueError, 'too long'):
            self.store.record(self.review, 's' * 201, 'injection', 'reported')
        with self.assertRaises(ValueError):
            self.store.record('REV-unknown', 's', 'injection', 'reported')

    def test_evidence_must_belong_to_the_scenario(self):
        other = self.ledger.review(self.ledger.get('reviews', self.review)['asset'], 'Other scenario')
        foreign = self.ledger.evidence(other, 'other body', 'supporting', 'Other')
        with self.assertRaisesRegex(ValueError, 'belong to this scenario'):
            self.store.record(self.review, 's', 'injection', 'reported', evidence=foreign)
        self.store.record(self.review, 's', 'injection', 'reported', evidence='traffic-#12')

    def test_ledger_document_and_summary(self):
        self.store.record(self.review, 'https://app.invalid/', 'injection', 'no_issue_found',
                          evidence=self.evidence)
        document = self.store.ledger(self.review)
        self.assertEqual(document['project'], 'synthetic')
        self.assertEqual(document['asset'], 'app.invalid')
        self.assertNotIn('injection', document['unexamined'])
        self.assertIn('ssrf', document['unexamined'])
        self.assertEqual(document['completeness']['state'], 'in_progress')
        summary = self.store.summary()
        self.assertEqual(summary['project'], 'synthetic')
        self.assertEqual(len(summary['reviews']), 1)
        self.assertGreater(summary['gaps'], 0)
        self.assertEqual(summary['incomplete'], [self.review])
        self.assertEqual(summary['counts']['no_issue_found'], 1)

    def test_released_run_with_no_gap_is_complete(self):
        self.ledger.db.executescript(WORKFLOW_SCHEMA)
        for name in mandatory_classes('web'):
            self.store.record(self.review, 'surface', name, 'reported', evidence=self.evidence)
        self.ledger.db.execute(
            "INSERT INTO findings(id,review,title,category,description,author) VALUES(?,?,?,?,?,?)",
            ('FND-x', self.review, 't', 'c', 'd', 'a'))
        self.ledger.db.execute(
            "INSERT INTO workflow_runs(id,finding,digest,state,stage,created) VALUES(?,?,?,?,?,?)",
            ('RUN-x', 'FND-x', 'd', 'released', 'release', '2026-01-01T00:00:00+00:00'))
        self.ledger.db.commit()
        document = self.store.ledger(self.review)
        self.assertTrue(document['completeness']['complete'], document['gaps'])

    def test_section_omits_release_dependent_state(self):
        self.store.record(self.review, 's', 'injection', 'reported')
        document = self.store.ledger(self.review)
        frozen = section(document, include_completeness=False)
        self.assertIn('in_progress' not in '\n'.join(frozen), [True])
        self.assertTrue(any('not clean' in line for line in frozen))
        self.assertIn('in_progress', '\n'.join(section(document)))


if __name__ == '__main__':
    unittest.main()
