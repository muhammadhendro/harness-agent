"""Hierarchical run budgets with a wrap-up reserve (ARTEX agent/budget.go).

Levels: project budget -> per-intent (one review task) budget. A child never
gets more than its parent has left, and a reserved margin is kept so a final
wrap-up step is always affordable. A dimension of zero means unlimited.

This module is pure arithmetic plus one small DB-backed meter. It never calls a
model and never approves anything.
"""
from typing import NamedTuple

UNLIMITED = 2 ** 63 - 1

class Budget(NamedTuple):
    tokens: int
    turns: int

class Spend(NamedTuple):
    tokens: int
    turns: int

def cap(value):
    return UNLIMITED if value is None or value <= 0 else value

def make(tokens, turns):
    return Budget(cap(tokens), cap(turns))

def effective(own, parent_remaining):
    return Budget(min(own.tokens, parent_remaining.tokens),
                  min(own.turns, parent_remaining.turns))

def left(capacity, spent):
    return UNLIMITED if capacity == UNLIMITED else max(capacity - spent, 0)

def remaining(budget, spent):
    return Budget(left(budget.tokens, spent.tokens), left(budget.turns, spent.turns))

def margin(budget, percent=5, floor_tokens=0, floor_turns=0):
    """Reserve kept for the wrap-up. Zero for an unlimited dimension."""
    def one(capacity, floor):
        if capacity == UNLIMITED:
            return 0
        return max(capacity * percent // 100, min(floor, capacity))
    return Budget(one(budget.tokens, floor_tokens), one(budget.turns, floor_turns))

def _room(rem, reserve):
    """Spendable room in one dimension, keeping the reserve (None = unlimited)."""
    if rem.tokens == UNLIMITED or rem.turns == UNLIMITED:
        return None
    return min(rem.tokens - reserve.tokens, rem.turns - reserve.turns)

def state(budget, spent, reserve=None):
    reserve = margin(budget) if reserve is None else reserve
    rem = remaining(budget, spent)
    hard = ((budget.tokens != UNLIMITED and spent.tokens >= budget.tokens)
            or (budget.turns != UNLIMITED and spent.turns >= budget.turns))
    dispatchable = not hard and (
        (rem.tokens == UNLIMITED or rem.tokens > reserve.tokens)
        and (rem.turns == UNLIMITED or rem.turns > reserve.turns))
    return dict(
        budget=dict(tokens=budget.tokens, turns=budget.turns),
        spent=dict(tokens=spent.tokens, turns=spent.turns),
        remaining=dict(tokens=rem.tokens, turns=rem.turns),
        margin=dict(tokens=reserve.tokens, turns=reserve.turns),
        dispatch=bool(dispatchable), hard_exhausted=bool(hard),
        line=line(budget, spent, rem, reserve, hard),
    )

def line(budget, spent, rem, reserve, hard):
    show = lambda value: 'unlimited' if value == UNLIMITED else str(value)
    if hard:
        return f'budget exhausted: spent {spent.tokens} tokens / {spent.turns} turns of {show(budget.tokens)} / {show(budget.turns)}'
    return (f'{show(rem.tokens)} tokens and {show(rem.turns)} turns left '
            f'(wrap-up reserve {reserve.tokens}/{reserve.turns})')


def token_room(document):
    """Token headroom for one reservation, keeping the wrap-up reserve."""
    remaining = document['remaining']['tokens']
    return None if remaining == UNLIMITED else remaining - document['margin']['tokens']

class BudgetLedger:
    """Reads and writes the workflow usage ledger for one project database."""

    def __init__(self, workflow):
        self.workflow = workflow
        self.db = workflow.db

    def _rows(self, query, args=()):
        return [dict(row) for row in self.db.execute(query, args)]

    def caps(self):
        task = self._rows('SELECT tokens, calls FROM workflow_budget WHERE id=1')
        intent = self._rows('SELECT tokens, calls FROM workflow_intent_budget WHERE id=1')
        return (make(task[0]['tokens'], task[0]['calls']) if task else None,
                make(intent[0]['tokens'], intent[0]['calls']) if intent else None)

    @staticmethod
    def _spend(rows):
        tokens = sum(row['reserved'] if row['actual'] is None else row['actual'] for row in rows)
        return Spend(tokens, len(rows))

    def task_spend(self):
        return self._spend(self._rows('SELECT reserved, actual FROM workflow_usage'))

    def intent_spend(self, task):
        return self._spend(self._rows(
            'SELECT reserved, actual FROM workflow_usage WHERE task=?', (task,)))

    def state(self, task=None):
        task_cap, intent_cap = self.caps()
        if task_cap is None:
            return None
        document = state(task_cap, self.task_spend())
        if intent_cap is not None and task is not None:
            own = effective(intent_cap, Budget(
                document['remaining']['tokens'], document['remaining']['turns']))
            document['intent'] = state(own, self.intent_spend(task))
        return document

    def check(self, task, amount):
        document = self.state(task)
        if document is None:
            raise ValueError('configure budget first')
        for level in (document, document.get('intent')):
            if level is None:
                continue
            if level['hard_exhausted'] or not level['dispatch']:
                raise ValueError('budget exhausted')
            room = token_room(level)
            if room is not None and amount > room:
                raise ValueError('budget exhausted')
        return document
