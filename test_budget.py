import unittest

from budget import (Budget, Spend, UNLIMITED, BudgetLedger, effective, left, make,
                    margin, remaining, state, token_room)


class TestArithmetic(unittest.TestCase):
    def test_zero_and_none_mean_unlimited(self):
        self.assertEqual(make(0, 0).tokens, UNLIMITED)
        self.assertEqual(make(None, 4).tokens, UNLIMITED)
        self.assertEqual(make(5, 4).turns, 4)

    def test_child_is_capped_by_parent_remaining(self):
        child = Budget(1000, 10)
        parent = Budget(400, UNLIMITED)
        self.assertEqual(effective(child, parent), Budget(400, 10))

    def test_remaining_never_goes_negative(self):
        self.assertEqual(remaining(Budget(10, 2), Spend(25, 3)), Budget(0, 0))
        self.assertEqual(left(UNLIMITED, 10 ** 6), UNLIMITED)

    def test_wrapup_margin(self):
        self.assertEqual(margin(Budget(1000, 100)), Budget(50, 5))
        self.assertEqual(margin(Budget(UNLIMITED, 10)), Budget(0, 0))
        self.assertEqual(margin(Budget(100, 1), floor_tokens=20, floor_turns=2), Budget(20, 1))


class TestState(unittest.TestCase):
    def test_dispatch_stops_at_the_reserve(self):
        budget = Budget(1000, 10)
        document = state(budget, Spend(940, 9))
        self.assertTrue(document['dispatch'])
        self.assertFalse(document['hard_exhausted'])
        self.assertEqual(token_room(document), 60 - 50)
        document = state(budget, Spend(980, 9))
        self.assertFalse(document['dispatch'])
        self.assertTrue(document['hard_exhausted'] is False)
        self.assertIn('wrap-up reserve', document['line'])

    def test_hard_exhaustion(self):
        document = state(Budget(100, 2), Spend(100, 1))
        self.assertTrue(document['hard_exhausted'])
        self.assertFalse(document['dispatch'])
        self.assertIn('exhausted', document['line'])


class TestLedger(unittest.TestCase):
    def setUp(self):
        from workflow import Workflow
        self.workflow = Workflow(':memory:')
        self.addCleanup(self.workflow.close)
        self.ledger = self.workflow.l
        self.ledger.init('synthetic', 'web', 'fixture only', ['app.invalid'])
        self.asset = self.ledger.asset('app.invalid', 'application')
        self.review = self.ledger.review(self.asset, 'Synthetic scenario')
        self.evidence = self.ledger.evidence(self.review, 'observed', 'supporting', 'Synthetic')
        self.finding = self.ledger.candidate(dict(
            review=self.review, title='Synthetic finding', category='Configuration',
            description='Synthetic only.', author='pentest-web',
            bindings=[dict(evidence=self.evidence, quote='observed')]))
        self.run = self.workflow.start(self.finding)

    def test_unconfigured_budget_refuses(self):
        packet = self.workflow.claim(self.run)
        with self.assertRaisesRegex(ValueError, 'configure budget first'):
            self.workflow.reserve(packet['task_id'], 'model', 10)

    def test_task_budget_keeps_a_reserve(self):
        self.workflow.budget(1000, 10)
        packet = self.workflow.claim(self.run)
        self.workflow.reserve(packet['task_id'], 'model', 950)
        self.workflow.settle(self.workflow.status()['usage'][0]['seq'], 950, 'ok')
        self.assertAlmostEqual(self.workflow.budgets.state()['remaining']['tokens'], 50.0)
        with self.assertRaisesRegex(ValueError, 'budget exhausted'):
            self.workflow.reserve(packet['task_id'], 'model', 1)

    def test_one_reservation_per_task(self):
        self.workflow.budget(1000, 10)
        packet = self.workflow.claim(self.run)
        self.workflow.reserve(packet['task_id'], 'model', 100)
        with self.assertRaisesRegex(ValueError, 'in-flight reservation'):
            self.workflow.reserve(packet['task_id'], 'model', 100)

    def test_intent_budget_is_a_slice_of_the_task(self):
        self.workflow.budget(10000, 10, intent_tokens=500, intent_calls=2)
        packet = self.workflow.claim(self.run)
        with self.assertRaisesRegex(ValueError, 'budget exhausted'):
            self.workflow.reserve(packet['task_id'], 'model', 480)  # 500 - 25 margin
        self.workflow.reserve(packet['task_id'], 'model', 400)
        with self.assertRaisesRegex(ValueError, 'positive slice'):
            self.workflow.budget(100, 1, intent_tokens=200, intent_calls=1)

    def test_state_is_reported(self):
        self.workflow.budget(2000, 5)
        document = self.workflow.status()['budget_state']
        self.assertEqual(document['budget']['tokens'], 2000)
        self.assertTrue(document['dispatch'])
        self.assertEqual(self.workflow.status()['intent_budget'], [])


if __name__ == '__main__':
    unittest.main()
