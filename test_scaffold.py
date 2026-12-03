import json
import tempfile
import unittest
from pathlib import Path

from core import Ledger
from scaffold import scaffold


class TestScaffold(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def test_creates_layout_scope_assets_and_greybox_config(self):
        result = scaffold(self.base, 'WEB-001', 'web', ['app.invalid', 'api.invalid'],
                          'AUTH-2026-014', 'https://app.invalid')
        project = self.base / 'projects' / 'WEB-001'
        for name in ('exchange', 'inventory', 'evidence', 'ledger.db', 'scope.json'):
            self.assertTrue((project / name).exists(), name)
        scope = json.loads((project / 'scope.json').read_text(encoding='utf-8'))
        self.assertEqual(scope, {'project': 'WEB-001', 'kind': 'web',
                                 'authorization': 'AUTH-2026-014',
                                 'scope': ['app.invalid', 'api.invalid']})
        greybox = json.loads((project / 'greybox.json').read_text(encoding='utf-8'))
        self.assertEqual(greybox['authorization_ref'], 'AUTH-2026-014')
        self.assertEqual(greybox['allow_methods'], ['GET'])
        self.assertTrue(any('greybox.py' in line for line in result['runbook']))
        self.assertEqual(result['specialists'], ['recon', 'js', 'authz'])
        self.assertEqual(sorted(result['assets']), ['api.invalid', 'app.invalid'])
        self.assertTrue(all(value.startswith('AST-') for value in result['assets'].values()))

        ledger = Ledger(project / 'ledger.db')
        try:
            self.assertEqual(ledger.meta()['kind'], 'web')
            labels = [row['label'] for row in ledger.rows('SELECT label FROM assets ORDER BY label')]
            self.assertEqual(labels, ['api.invalid', 'app.invalid'])
        finally:
            ledger.close()

    def test_second_run_is_idempotent(self):
        scaffold(self.base, 'WEB-002', 'api', ['api.invalid'], 'AUTH-2')
        second = scaffold(self.base, 'WEB-002', 'api', ['api.invalid'], 'AUTH-2')
        self.assertEqual(len(second['assets']), 1)
        ledger = Ledger(self.base / 'projects' / 'WEB-002' / 'ledger.db')
        try:
            self.assertEqual(len(ledger.rows('SELECT * FROM assets')), 1)
        finally:
            ledger.close()

    def test_refuses_conflicting_scope(self):
        scaffold(self.base, 'WEB-003', 'web', ['app.invalid'], 'AUTH-3')
        with self.assertRaisesRegex(ValueError, 'different scope or authorization'):
            scaffold(self.base, 'WEB-003', 'web', ['other.invalid'], 'AUTH-3')
        with self.assertRaisesRegex(ValueError, 'different scope or authorization'):
            scaffold(self.base, 'WEB-003', 'web', ['app.invalid'], 'AUTH-CHANGED')

    def test_refuses_invalid_input(self):
        with self.assertRaisesRegex(ValueError, 'invalid project ID'):
            scaffold(self.base, '../escape', 'web', ['app.invalid'], 'AUTH')
        with self.assertRaisesRegex(ValueError, 'invalid assessment kind'):
            scaffold(self.base, 'P1', 'cloud', ['app.invalid'], 'AUTH')
        with self.assertRaisesRegex(ValueError, 'scope label'):
            scaffold(self.base, 'P2', 'web', ['  '], 'AUTH')
        with self.assertRaisesRegex(ValueError, 'authorization'):
            scaffold(self.base, 'P3', 'web', ['app.invalid'], ' ')


if __name__ == '__main__':
    unittest.main()
