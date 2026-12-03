"""Linked evidence and workflow views for offline operator review."""
import json

from core import canonical, digest, nonempty, now, require, sha
from coverage_ledger import CoverageStore


COVERAGE_SCHEMA = """
CREATE TABLE IF NOT EXISTS workflow_coverage_proofs (
    seq INTEGER PRIMARY KEY,
    review TEXT NOT NULL REFERENCES reviews(id),
    proof TEXT NOT NULL,
    operator TEXT NOT NULL,
    created TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS workflow_coverage_review ON workflow_coverage_proofs(review, seq);
CREATE INDEX IF NOT EXISTS review_events_entity ON events(entity, seq);
"""


class ReviewGraph:
    def __init__(self, workflow):
        self.workflow = workflow
        self.ledger = workflow.l
        self.db = workflow.db

    def _subject(self, review_id):
        review = self.ledger.get('reviews', review_id)
        asset = self.ledger.get('assets', review['asset'])
        meta = self.ledger.meta()
        require(asset['label'] in meta['scope'], 'review asset is outside scope')
        evidence = self.ledger.rows(
            'SELECT id, role, digest FROM evidence WHERE review=? ORDER BY id', (review_id,),
        )
        candidates = self.ledger.rows(
            """SELECT f.id, f.version, f.state, r.id AS run, r.state AS run_state,
                      r.stage, r.digest AS candidate_digest
               FROM findings f LEFT JOIN workflow_runs r ON r.finding=f.id
               WHERE f.review=? ORDER BY f.id""", (review_id,),
        )
        for candidate in candidates:
            candidate['review_state'] = self._finding_state(candidate)
        return review, dict(
            project=meta['project'], kind=meta['kind'], review=review_id,
            scenario=review['scenario'], asset=asset, evidence=evidence, candidates=candidates,
        )

    @staticmethod
    def _finding_state(candidate):
        if candidate['run'] is None:
            if candidate['state'] == 'risk_assessed':
                return 'validated'
            return candidate['state'] if candidate['state'] in ('validated', 'approved', 'rejected') else 'candidate'
        if candidate['run_state'] == 'rejected':
            return 'rejected'
        if candidate['stage'] in ('reporter', 'qa', 'release'):
            return 'approved'
        if candidate['stage'] in ('risk', 'approval'):
            return 'validated'
        return 'candidate'

    def _draft(self, subject, evidence_refs, note):
        require(nonempty(note) and len(note.encode('utf-8')) <= 12000, 'coverage rationale required')
        require(isinstance(evidence_refs, list) and 1 <= len(evidence_refs) <= 50,
                'provide one to fifty coverage evidence references')
        cited = {}
        for ref in evidence_refs:
            require(isinstance(ref, dict) and nonempty(ref.get('evidence')) and nonempty(ref.get('quote')),
                    'evidence ID and exact quote required')
            evidence_id, quote = ref['evidence'], ref['quote']
            require(len(quote.encode('utf-8')) <= 4096, 'coverage quote exceeds 4096 bytes')
            require(evidence_id not in cited, 'duplicate coverage evidence ID')
            evidence = self.ledger.checked(evidence_id)
            require(evidence['review'] == subject['review'] and quote in evidence['body'],
                    'coverage quote must be in evidence for this scenario')
            cited[evidence_id] = dict(evidence=evidence_id, quote=quote, digest=evidence['digest'])
        proof = dict(
            version=1, project=subject['project'], review=subject['review'],
            context_digest=digest(subject), evidence_refs=[cited[key] for key in sorted(cited)], note=note,
        )
        return dict(proof, proof_digest=digest(proof))

    def draft(self, review_id, evidence_refs, note):
        with self.workflow.read():
            _, subject = self._subject(review_id)
            return self._draft(subject, evidence_refs, note)

    def _latest(self, review_id):
        rows = self.ledger.rows(
            """SELECT seq, proof, operator, created FROM workflow_coverage_proofs
               WHERE review=? ORDER BY seq DESC LIMIT 1""", (review_id,),
        )
        if not rows:
            return None
        row = rows[0]
        row['proof'] = json.loads(row['proof'])
        return row

    def record(self, proof, operator):
        require(nonempty(operator) and len(operator) <= 200, 'operator required')
        require(isinstance(proof, dict) and nonempty(proof.get('review')), 'coverage draft required')
        with self.workflow.tx():
            review, subject = self._subject(proof['review'])
            current = self._draft(subject, proof.get('evidence_refs'), proof.get('note'))
            require(proof == current, 'coverage draft changed or is stale')
            latest = self._latest(review['id'])
            if (latest and latest['proof'] == current and review['status'] == 'reviewed'
                    and review['note'] == current['note']):
                return dict(seq=latest['seq'], proof_digest=current['proof_digest'])
            cursor = self.db.execute(
                'INSERT INTO workflow_coverage_proofs(review,proof,operator,created) VALUES(?,?,?,?)',
                (review['id'], canonical(current), operator, now()),
            )
            self.ledger._update_coverage(review['id'], 'reviewed', current['note'])
            result = dict(seq=cursor.lastrowid, proof_digest=current['proof_digest'])
            self.ledger.event(review['id'], 'coverage_attested', canonical(result))
            return result

    def _coverage(self, review, subject):
        latest = self._latest(review['id'])
        if latest is None:
            state = 'legacy_reviewed' if review['status'] == 'reviewed' else 'missing'
            return dict(status=review['status'], proof_state=state)

        proof = latest.pop('proof')
        state = 'stale'
        if review['status'] == 'reviewed' and review['note'] == proof.get('note'):
            try:
                if proof == self._draft(subject, proof['evidence_refs'], proof['note']):
                    state = 'current'
            except (KeyError, TypeError, ValueError):
                pass
        return dict(
            status=review['status'], proof_state=state, **latest, proof_digest=proof['proof_digest'],
            evidence_ids=[ref['evidence'] for ref in proof['evidence_refs']],
        )

    def build(self, review_id):
        with self.workflow.read():
            review, subject = self._subject(review_id)
            bindings = []
            for candidate in subject['candidates']:
                for ref in self.ledger.verify(candidate['id']):
                    bindings.append(dict(
                        finding=candidate['id'], evidence=ref['evidence'],
                        digest=ref['digest'], quote_digest=sha(ref['quote']),
                    ))
            tasks = self.ledger.rows(
                """SELECT t.id, t.run, t.stage, t.state, t.attempt, t.created
                   FROM workflow_tasks t JOIN workflow_runs r ON r.id=t.run
                   JOIN findings f ON f.id=r.finding WHERE f.review=? ORDER BY t.created,t.id""",
                (review_id,),
            )
            audit = self.ledger.rows(
                """SELECT e.seq, e.entity AS task, e.action, e.detail, e.at
                   FROM events e JOIN workflow_tasks t ON t.id=e.entity
                   JOIN workflow_runs r ON r.id=t.run JOIN findings f ON f.id=r.finding
                   WHERE f.review=? AND e.action IN ('claimed','recovered','completed')
                   ORDER BY e.seq""", (review_id,),
            )
            for event in audit:
                detail = event.pop('detail')
                if detail.startswith('{'):
                    event['detail'] = json.loads(detail)
            coverage = self._coverage(review, subject)
            coverage['open_candidates'] = [
                candidate['id'] for candidate in subject['candidates']
                if (candidate['run_state'] or candidate['state']) not in ('released', 'rejected', 'approved')
            ]
            return dict(
                **subject, context_digest=digest(subject), bindings=bindings, tasks=tasks, audit=audit,
                coverage=coverage, coverage_ledger=CoverageStore(self.ledger).ledger(review_id),
            )
