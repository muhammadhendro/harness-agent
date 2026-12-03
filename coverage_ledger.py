"""Coverage ledger: what was examined, per surface and risk class.

Ported from ARTEX `db/coverage_ledger.go`. Two layers: this agent/operator
reported ledger, and the machine-observed findings count. The ledger adds the
risk-class dimension and negative results, so an absent finding is never read as
a clean target. A mandatory class with no entry is unexamined, and
`no_issue_found` is never derived from the absence of a finding.

Offline only: no target connections, no scanning, no model calls.
"""
import argparse
import json
import sqlite3
import unicodedata
from pathlib import Path

from core import now

COVERAGE_LEDGER_SCHEMA = """
CREATE TABLE IF NOT EXISTS coverage_ledger(
    review TEXT NOT NULL REFERENCES reviews(id),
    surface TEXT NOT NULL,
    risk_area TEXT NOT NULL,
    outcome TEXT NOT NULL,
    evidence TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    worker TEXT NOT NULL DEFAULT '',
    updated TEXT NOT NULL,
    PRIMARY KEY(review, surface, risk_area)
);
CREATE TABLE IF NOT EXISTS coverage_ledger_history(
    seq INTEGER PRIMARY KEY,
    review TEXT NOT NULL,
    surface TEXT NOT NULL,
    risk_area TEXT NOT NULL,
    outcome TEXT NOT NULL,
    evidence TEXT NOT NULL,
    reason TEXT NOT NULL,
    worker TEXT NOT NULL,
    at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS coverage_ledger_review ON coverage_ledger(review, risk_area, surface);
"""

OUTCOMES = ('reported', 'no_issue_found', 'ruled_out', 'not_applicable', 'needs_follow_up')
GAP_NEEDS_FOLLOW_UP = 'needs_follow_up'
GAP_UNRECORDED_RISK_CLASS = 'unrecorded_risk_class'
GAP_MISSING_EVIDENCE = 'missing_evidence'
GAP_MISSING_REASON = 'missing_reason'

MAX_SURFACE = 200
MAX_RISK_AREA = 64
MAX_EVIDENCE = 500
MAX_REASON = 500
MAX_ROWS_PER_REVIEW = 2000

ROOT = Path(__file__).resolve().parent
CATALOG = json.loads((ROOT / 'risk-catalog.json').read_text(encoding='utf-8'))


def mandatory_classes(kind):
    return [name for name in CATALOG.get(kind, {}) if not name.startswith('_')]


def normalize_field(value):
    """Fold agent-reported text to one line, as ARTEX does before storing it."""
    if not isinstance(value, str):
        return ''
    text = ''.join(' ' if (unicodedata.category(char) == 'Cc' or char in '\u2028\u2029') else char
                   for char in value)
    return ' '.join(text.split())


def normalize_risk_area(value):
    return normalize_field(value).lower()


def _gap(kind, surface, risk_area):
    return dict(kind=kind, surface=surface, risk_area=risk_area)


def _gap_text(gap):
    return ' '.join(part for part in (gap['kind'], gap.get('surface', ''), gap['risk_area']) if part)


def build_ledger(entries, mandatory=(), completeness=None):
    """Derive gaps and unexamined classes. Never reads findings."""
    gaps, unexamined, seen = [], [], set()
    for entry in entries:
        seen.add(normalize_risk_area(entry['risk_area']))
        outcome = entry['outcome']
        if outcome == 'needs_follow_up':
            gaps.append(_gap(GAP_NEEDS_FOLLOW_UP, entry['surface'], entry['risk_area']))
        elif outcome == 'no_issue_found' and not entry.get('evidence', '').strip():
            gaps.append(_gap(GAP_MISSING_EVIDENCE, entry['surface'], entry['risk_area']))
        elif outcome in ('ruled_out', 'not_applicable') and not entry.get('reason', '').strip():
            gaps.append(_gap(GAP_MISSING_REASON, entry['surface'], entry['risk_area']))
    for name in mandatory:
        name = normalize_risk_area(name)
        if name and name not in seen and name not in unexamined:
            unexamined.append(name)
    unexamined.sort()
    gaps = [_gap(GAP_UNRECORDED_RISK_CLASS, '', name) for name in unexamined] + gaps
    counts = {outcome: 0 for outcome in OUTCOMES}
    for entry in entries:
        counts[entry['outcome']] = counts.get(entry['outcome'], 0) + 1
    return dict(
        entries=entries, gaps=gaps, unexamined=unexamined, counts=counts,
        findings_by_class={}, completeness=completeness or {},
    )


def completeness_for(review_status, run_state, gaps):
    """Only a released run with no open gap is complete. A caveat is always set."""
    if review_status == 'not_applicable':
        state = 'not_applicable'
    elif run_state in ('rejected', 'qa_failed', 'needs_review'):
        state = 'aborted'
    elif review_status == 'blocked':
        state = 'blocked'
    elif run_state == 'released':
        state = 'complete' if not gaps else 'incomplete'
    elif review_status == 'reviewed':
        state = 'incomplete'
    else:
        state = 'in_progress'
    if state == 'complete':
        caveat = ('Run ended with a released finding and no open coverage gap. '
                  'Classes listed as unexamined were not tested and are not clean.')
    else:
        caveat = (f'Incomplete coverage ({state}): the absence of a finding does not mean '
                  'the target is clean; unexamined classes and open gaps were not covered.')
    return dict(complete=state == 'complete', state=state, caveat=caveat)


class CoverageStore:
    def __init__(self, ledger):
        self.book = ledger
        self.db = ledger.db

    def _rows(self, query, args=()):
        return [dict(row) for row in self.db.execute(query, args)]

    def _run_state(self, review):
        try:
            rows = self._rows(
                """SELECT r.state FROM findings f JOIN workflow_runs r ON r.finding=f.id
                   WHERE f.review=?""", (review,))
        except sqlite3.OperationalError:
            return None
        states = {row['state'] for row in rows}
        for candidate in ('active', 'released', 'rejected', 'qa_failed', 'needs_review'):
            if candidate in states:
                return candidate
        return None

    def _findings_by_class(self, review):
        rows = self._rows(
            "SELECT lower(trim(category)) AS name, COUNT(*) AS n FROM findings "
            "WHERE review=? AND trim(category)<>'' GROUP BY 1", (review,))
        return {row['name']: row['n'] for row in rows}

    def _check_evidence(self, review, evidence):
        if not evidence.startswith('EVD-'):
            return
        rows = self._rows('SELECT review FROM evidence WHERE id=?', (evidence,))
        if not rows or rows[0]['review'] != review:
            raise ValueError('cited evidence must belong to this scenario')

    def record(self, review, surface, risk_area, outcome, evidence='', reason='', worker=''):
        self.book.get('reviews', review)
        surface = normalize_field(surface)
        risk_area = normalize_risk_area(risk_area)
        outcome = normalize_field(outcome).lower()
        evidence, reason = normalize_field(evidence), normalize_field(reason)
        worker = normalize_field(worker)[:200]
        if not surface or not risk_area:
            raise ValueError('surface and risk area are required')
        if outcome not in OUTCOMES:
            raise ValueError('outcome must be one of ' + ', '.join(OUTCOMES))
        for name, value, limit in (('surface', surface, MAX_SURFACE),
                                   ('risk_area', risk_area, MAX_RISK_AREA),
                                   ('evidence', evidence, MAX_EVIDENCE),
                                   ('reason', reason, MAX_REASON)):
            if len(value) > limit:
                raise ValueError(f'{name} too long (max {limit})')
        self._check_evidence(review, evidence)
        existing = self._rows(
            'SELECT 1 FROM coverage_ledger WHERE review=? AND surface=? AND risk_area=?',
            (review, surface, risk_area))
        if not existing and len(self._rows(
                'SELECT 1 FROM coverage_ledger WHERE review=?', (review,))) >= MAX_ROWS_PER_REVIEW:
            raise ValueError(f'coverage ledger full for this scenario (max {MAX_ROWS_PER_REVIEW}): '
                             'update an existing surface and risk area instead')
        at = now()
        entry = dict(surface=surface, risk_area=risk_area, outcome=outcome,
                     evidence=evidence, reason=reason, worker=worker)
        with self.db:
            self.db.execute(
                'INSERT INTO coverage_ledger_history(review,surface,risk_area,outcome,evidence,reason,worker,at) '
                'VALUES(?,?,?,?,?,?,?,?)',
                (review, surface, risk_area, outcome, evidence, reason, worker, at))
            self.db.execute(
                """INSERT INTO coverage_ledger(review,surface,risk_area,outcome,evidence,reason,worker,updated)
                   VALUES(?,?,?,?,?,?,?,?)
                   ON CONFLICT(review,surface,risk_area) DO UPDATE SET outcome=excluded.outcome,
                   evidence=excluded.evidence, reason=excluded.reason, worker=excluded.worker,
                   updated=excluded.updated""",
                (review, surface, risk_area, outcome, evidence, reason, worker, at))
            self.book.event(review, 'coverage_entry', f'{risk_area}:{outcome}')
        own = [gap for gap in build_ledger([entry])['gaps'] if gap['kind'] != GAP_UNRECORDED_RISK_CLASS]
        return dict(recorded=True, entry=entry,
                    status='recorded_with_gap' if own else 'recorded',
                    gaps=own)

    def ledger(self, review):
        record = self.book.get('reviews', review)
        asset = self.book.get('assets', record['asset'])
        meta = self.book.meta()
        entries = self._rows(
            'SELECT surface,risk_area,outcome,evidence,reason,worker,updated FROM coverage_ledger '
            'WHERE review=? ORDER BY risk_area, surface', (review,))
        run_state = self._run_state(review)
        document = build_ledger(entries, mandatory_classes(meta['kind']))
        document['completeness'] = completeness_for(record['status'], run_state, document['gaps'])
        document.update(
            project=meta['project'], kind=meta['kind'], review=review,
            scenario=record['scenario'], asset=asset['label'], status=record['status'],
            run_state=run_state, mandatory=mandatory_classes(meta['kind']),
            findings_by_class=self._findings_by_class(review),
        )
        return document

    def summary(self):
        meta = self.book.meta()
        reviews = []
        for row in self._rows('SELECT id, scenario, status FROM reviews ORDER BY id'):
            document = self.ledger(row['id'])
            reviews.append(dict(
                review=row['id'], scenario=row['scenario'], status=row['status'],
                entries=len(document['entries']), gaps=len(document['gaps']),
                unexamined=document['unexamined'], completeness=document['completeness'],
                counts=document['counts'],
            ))
        counts = {outcome: 0 for outcome in OUTCOMES}
        for row in reviews:
            for outcome, number in row['counts'].items():
                counts[outcome] = counts.get(outcome, 0) + number
        incomplete = [row['review'] for row in reviews if not row['completeness']['complete']]
        return dict(
            project=meta['project'], kind=meta['kind'],
            mandatory=mandatory_classes(meta['kind']), counts=counts,
            gaps=sum(row['gaps'] for row in reviews), reviews=reviews,
            incomplete=incomplete,
            caveat='An unexamined risk class is not clean. Gaps stay open until an operator records an entry.',
        )


def section(document, include_completeness=True):
    """Markdown lines for a report or a status view.

    Release digests bind this text, so a draft omits the completeness state:
    that state flips from in_progress to complete when the run is released.
    """
    counts = document['counts']
    present = ', '.join(f'{name} {number}' for name, number in counts.items() if number) or 'none'
    caveat = ('An unexamined class or an open gap means the target is not clean; '
              'an absent finding never closes a class.')
    lines = [
        '### Coverage (scenario)',
        f"Ledger entries: {len(document['entries'])} ({present}); open gaps: {len(document['gaps'])}.",
        document['completeness'].get('caveat', '') if include_completeness else caveat,
    ]
    if document['unexamined']:
        lines.append('Unexamined mandatory classes: ' + ', '.join(document['unexamined']) + '.')
    for gap in document['gaps'][:25]:
        lines.append('- ' + _gap_text(gap))
    if len(document['gaps']) > 25:
        lines.append(f"- and {len(document['gaps']) - 25} more (see coverage-ledger)")
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db', required=True)
    sub = parser.add_subparsers(dest='cmd', required=True)
    record = sub.add_parser('record')
    record.add_argument('review')
    record.add_argument('surface')
    record.add_argument('risk_area')
    record.add_argument('outcome', choices=OUTCOMES)
    record.add_argument('--evidence', default='')
    record.add_argument('--reason', default='')
    record.add_argument('--worker', default='operator')
    show = sub.add_parser('show')
    show.add_argument('review')
    sub.add_parser('summary')
    args = parser.parse_args()
    from core import Ledger, dump
    ledger = Ledger(args.db)
    ledger.db.executescript(COVERAGE_LEDGER_SCHEMA)
    store = CoverageStore(ledger)
    try:
        if args.cmd == 'record':
            result = store.record(args.review, args.surface, args.risk_area, args.outcome,
                                 evidence=args.evidence, reason=args.reason, worker=args.worker)
        elif args.cmd == 'show':
            result = store.ledger(args.review)
        else:
            result = store.summary()
        print(dump(result))
    except (ValueError, KeyError, sqlite3.Error) as error:
        parser.exit(1, str(error) + '\n')
    finally:
        ledger.close()


if __name__ == '__main__':
    main()
