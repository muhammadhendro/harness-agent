import tempfile,unittest,json
from pathlib import Path
from core import Ledger,dump
from snapshot_reader import Reader
class TestLedger(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.path=Path(self.tmp.name); self.l=Ledger(self.path/'ledger.db'); self.l.init('demo','web','synthetic',['app.invalid','other.invalid']); self.a=self.l.asset('app.invalid','app'); self.r=self.l.review(self.a,'scenario'); self.e=self.l.evidence(self.r,'synthetic observed text','supporting','caption')
    def tearDown(self): self.l.close(); self.tmp.cleanup()
    def candidate(self,**kw):
        d=dict(review=self.r,title='Observation',category='Configuration',description='Synthetic observation',author='pentest-web',bindings=[dict(evidence=self.e,quote='observed text')]); d.update(kw); return self.l.candidate(d)
    def validation(self,**kw):
        d=dict(version=1,reviewer='pentest-validator',decision='validated',reason='supported observation',limitations='synthetic',evidence_ids=[self.e]); d.update(kw); return d
    def risk(self): return dict(version=1,analyst='risk',severity='Informational',cvss_vector=None,impact='none demonstrated',root_cause='unknown',recommendations='review',expected_secure_behavior='reviewed configuration',justification='no score',mapping='unassigned',references='none')
    def test_scope(self):
        with self.assertRaises(ValueError): self.l.asset('out-of-scope.invalid','app')
    def test_hash(self):
        self.l.db.execute('UPDATE evidence SET body=? WHERE id=?',('changed',self.e)); self.l.db.commit()
        with self.assertRaises(ValueError): self.l.checked(self.e)
    def test_bad_quote_rollback(self):
        with self.assertRaises(ValueError): self.candidate(bindings=[dict(evidence=self.e,quote='not present')])
        self.assertEqual(self.l.rows('SELECT * FROM findings'),[])
    def test_cross_review(self):
        r=self.l.review(self.a,'other scenario')
        with self.assertRaises(ValueError): self.candidate(review=r)
    def test_same_reviewer(self):
        f=self.candidate()
        with self.assertRaises(ValueError): self.l.validate(f,self.validation(reviewer='PENTEST-WEB'))
    def test_stale_validation(self):
        f=self.candidate()
        with self.assertRaises(ValueError): self.l.validate(f,self.validation(version=2))
    def test_incomplete_evidence(self):
        f=self.candidate()
        with self.assertRaises(ValueError): self.l.validate(f,self.validation(evidence_ids=[]))
    def test_pipeline(self):
        f=self.candidate(); self.assertNotIn(f,self.l.report())
        with self.assertRaises(ValueError): self.l.approve(f,'operator','note')
        self.l.validate(f,self.validation()); self.assertNotIn(f,self.l.report()); self.l.risk(f,self.risk()); self.assertNotIn(f,self.l.report()); self.l.approve(f,'operator','approved synthetic example'); self.assertIn(f,self.l.report()); self.assertIn('caption',self.l.report())
    def test_rejected(self):
        f=self.candidate(); self.l.validate(f,self.validation(decision='rejected'))
        with self.assertRaises(ValueError): self.l.risk(f,self.risk())
        self.assertNotIn(f,self.l.report())
    def test_coverage(self):
        r=self.l.review(self.a,'untested')
        with self.assertRaises(ValueError): self.l.coverage(r,'reviewed','note')
        self.l.coverage(self.r,'reviewed','evidence reviewed'); self.assertEqual(self.l.snapshot()['coverage']['percent'],50)
    def test_reader(self):
        self.candidate(); p=self.path/'snapshot.json'; p.write_text(dump(self.l.snapshot()),encoding='utf-8'); r=Reader(p); self.assertFalse(r.evidence(self.e)['has_text']); self.assertEqual(r.overview()['counts']['findings'],1)
        p.write_text(dump(self.l.snapshot(True)),encoding='utf-8'); self.assertEqual(r.evidence(self.e,0,9)['segment'],'synthetic'); self.assertTrue(r.evidence(self.e,0,9)['more'])
        with self.assertRaises(ValueError): r.list_records('events')
if __name__=='__main__': unittest.main()
