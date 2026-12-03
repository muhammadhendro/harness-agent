import tempfile, unittest, json
from pathlib import Path
from core import Ledger, sha
from snapshot_reader import Reader
from workflow import AUTHORIZATION_STAGE, SPECIALTIES, Workflow
from model_review import run_model
class TestWorkflow(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.path=Path(self.tmp.name)/'ledger.db'; self.w=Workflow(self.path); l=self.w.l; l.init('demo','web','synthetic only',['app.invalid']); a=l.asset('app.invalid','application'); self.rev=l.review(a,'synthetic'); self.e=l.evidence(self.rev,'Content-Type: text/html','supporting','Synthetic header'); self.c=dict(review=self.rev,title='Header observation',category='Configuration',description='Only a header observation.',author='pentest-web',bindings=[dict(evidence=self.e,quote='Content-Type: text/html')]); self.f=l.candidate(self.c); self.r=self.w.start(self.f)
    def tearDown(self): self.w.close(); self.tmp.cleanup()
    def response(self,p,**kw):
        d=dict(role=p['role'],packet_digest=p['packet_digest']); stage=p['stage']
        if stage in ('validator','critic'): d.update(decision='validated',reason='Observation supported',limitations='Synthetic; no exploit claim',evidence_ids=[self.e])
        elif stage=='risk': d.update(severity='Informational',cvss_vector=None,impact='None demonstrated',root_cause='Unknown',recommendations='Review configuration',expected_secure_behavior='Conform to requirements',justification='No demonstrated impact',mapping='Not assigned',references='Not verified')
        elif stage=='reporter': d.update(finding_id=self.f,summary='Synthetic header observation only.')
        elif stage=='qa': d.update(decision='pass',reason='Consistent',issues=[],draft_digest=sha(p['draft']))
        d.update(kw); return d
    def submit(self,**kw):
        p=self.w.claim(self.r); self.w.submit(p['task_id'],self.response(p,**kw)); return p
    def to_approval(self): self.submit(); self.submit(); self.submit()
    def to_release(self): self.to_approval(); self.w.operator(self.r,'approval','operator','approved synthetic finding'); self.submit(); self.submit()
    def test_full(self):
        self.to_release(); self.assertRaises(ValueError,self.w.report,self.r); self.w.operator(self.r,'release','operator','approved final draft'); self.assertIn(self.e,self.w.report(self.r)); self.assertIn('Synthetic header observation only',self.w.report(self.r)); self.assertEqual(self.w.status()['runs'][0]['state'],'released')
    def test_blind_critic(self):
        self.submit(); p=self.w.claim(self.r); self.assertEqual(p['previous'],{}); self.assertIn('web-review',p['skills'])
    def test_duplicate(self):
        f=self.w.l.candidate(dict(self.c,title=' HEADER   OBSERVATION ')); self.assertRaises(ValueError,self.w.start,f)
    def test_missing_evidence(self):
        p=self.w.claim(self.r); self.assertRaises(ValueError,self.w.submit,p['task_id'],self.response(p,evidence_ids=[]))
    def test_early_approval(self): self.assertRaises(ValueError,self.w.operator,self.r,'approval','operator','note')
    def test_reject(self): self.submit(decision='rejected'); self.assertEqual(self.w.status()['runs'][0]['state'],'rejected'); self.assertRaises(ValueError,self.w.report,self.r)
    def test_critic_disagreement(self): self.submit(); self.submit(decision='rejected'); self.assertEqual(self.w.status()['runs'][0]['state'],'needs_review')
    def test_recovery(self):
        p=self.w.claim(self.r); self.w.close(); self.w=Workflow(self.path); self.assertRaises(ValueError,self.w.claim,self.r); self.w.recover(p['task_id']); new=self.w.claim(self.r); self.assertNotEqual(new['packet_digest'],p['packet_digest']); self.assertRaises(ValueError,self.w.submit,new['task_id'],self.response(p)); self.w.submit(new['task_id'],self.response(new))
    def test_tamper(self):
        p=self.w.claim(self.r); self.w.db.execute('UPDATE evidence SET body=? WHERE id=?',('changed',self.e)); self.w.db.commit(); self.assertRaises(ValueError,self.w.submit,p['task_id'],self.response(p))
    def test_qa_digest(self):
        self.to_approval(); self.w.operator(self.r,'approval','operator','note'); self.submit(); p=self.w.claim(self.r); self.assertRaises(ValueError,self.w.submit,p['task_id'],self.response(p,draft_digest='bad'))
    def test_qa_fail(self):
        self.to_approval(); self.w.operator(self.r,'approval','operator','note'); self.submit(); self.submit(decision='fail',issues=['inconsistent']); self.assertRaises(ValueError,self.w.operator,self.r,'release','operator','note')
    def test_legacy_guard(self): self.assertRaises(ValueError,self.w.l.approve,self.f,'op','note')
    def test_budget(self):
        p=self.w.claim(self.r); self.w.budget(100,1); x=self.w.reserve(p['task_id'],'mock',90); self.w.settle(x,None,'failed'); self.assertRaises(ValueError,self.w.reserve,p['task_id'],'mock',1)
    def test_model_mock(self):
        p=self.w.claim(self.r); self.w.budget(100000,2); config=dict(endpoint='http://127.0.0.1:20128/v1/chat/completions',allow_sanitized_export=True,models={s:s for s in ('validator','critic','risk','reporter','qa')});
        def fake(url,body,headers):
            self.assertNotIn('tools',json.loads(body)); return {'choices':[{'message':{'content':json.dumps(self.response(p))}}],'usage':{'total_tokens':123}}
        d=run_model(self.w,p['task_id'],config,fake); self.assertEqual(self.w.status()['usage'][0]['actual'],123); self.w.submit(p['task_id'],d)
        config['endpoint']='https://example.invalid/v1/chat/completions'; self.assertRaises(ValueError,run_model,self.w,p['task_id'],config,fake)
    def test_model_reject_endpoint(self):
        p=self.w.claim(self.r); self.w.budget(100000,2); self.assertRaises(ValueError,run_model,self.w,p['task_id'],dict(endpoint='https://example.invalid/v1/chat/completions',allow_sanitized_export=True),lambda *a: None)
    def test_retest(self):
        self.to_release(); self.w.operator(self.r,'release','operator','approved'); old=self.w.report(self.r); self.assertRaises(ValueError,self.w.retest,self.r,self.e,'fixed','operator','note'); e=self.w.l.evidence(self.rev,'New synthetic data','verification','Retest artifact'); self.w.retest(self.r,e,'cannot_confirm','operator','insufficient comparison'); self.assertEqual(self.w.report(self.r),old); self.assertEqual(len(self.w.status()['retests']),1)
    def test_publish(self): self.assertEqual(self.w.publish()['workflow']['route'],'pentest-web'); self.assertNotIn('body',self.w.publish()['evidence'][0])
    def test_manual_specialist_routes_and_exact_quotes(self):
        for specialty, (stage, role, guide, kinds) in SPECIALTIES.items():
            if stage == AUTHORIZATION_STAGE:
                continue
            with self.subTest(specialty=specialty):
                workflow = Workflow(':memory:')
                try:
                    ledger = workflow.l
                    ledger.init('demo', kinds[0], 'synthetic only', ['asset.invalid'])
                    asset = ledger.asset('asset.invalid', 'application')
                    review = ledger.review(asset, 'Synthetic configuration observation')
                    quote = 'mode: example'
                    evidence = ledger.evidence(review, quote, 'supporting', 'Synthetic configuration')
                    finding = ledger.candidate(dict(
                        review=review, title='Inventory note', description='Synthetic inventory.',
                        category='Configuration', author=role, bindings=[dict(evidence=evidence, quote=quote)],
                    ))
                    run = workflow.start(finding, specialist=specialty)
                    packet = workflow.claim(run)
                    self.assertEqual((packet['stage'], packet['role']), (stage, role))
                    self.assertIn(guide, packet['skills'])
                    draft = dict(
                        role=role, packet_digest=packet['packet_digest'], decision='ready_for_validation',
                        reason='The excerpt records a configuration value.', limitations='Synthetic only.',
                        evidence_refs=[dict(evidence=evidence, quote='mode: changed')],
                    )
                    with self.assertRaisesRegex(ValueError, 'changed evidence'):
                        workflow.submit(packet['task_id'], draft)
                    draft['evidence_refs'][0]['quote'] = quote
                    workflow.submit(packet['task_id'], draft)
                    validator = workflow.claim(run)
                    self.assertEqual(validator['role'], 'pentest-validator')
                    self.assertEqual(validator['previous'], {})
                    self.assertEqual(ledger.get('findings', finding)['state'], 'candidate')
                    self.assertEqual(ledger.get('reviews', review)['status'], 'not_tested')
                finally:
                    workflow.close()

    def test_specialist_queue_survives_reopening(self):
        candidate = self.w.l.candidate(dict(self.c, title='Second synthetic candidate'))
        with self.assertRaisesRegex(ValueError, 'duplicate technical specialty'):
            self.w.start(candidate, specialist=['recon', 'recon'])
        with self.assertRaisesRegex(ValueError, 'unavailable'):
            self.w.start(candidate, specialist=['recon', 'mobile'])

        run = self.w.start(candidate, specialist=['js', 'recon'])
        for stage in ('web_recon', 'web_js'):
            self.w.close()
            self.w = Workflow(self.path)
            packet = self.w.claim(run)
            self.assertEqual(packet['stage'], stage)
            self.w.submit(packet['task_id'], dict(
                role=packet['role'], packet_digest=packet['packet_digest'], decision='ready_for_validation',
                reason='The evidence is sufficient for review.', limitations='Synthetic data.',
                evidence_refs=self.c['bindings'],
            ))
        validator = self.w.claim(run)
        self.assertEqual(validator['stage'], 'validator')
        self.assertEqual(validator['previous'], {})

    def test_specialist_needs_evidence_stops_run(self):
        candidate = self.w.l.candidate(dict(self.c, title='Second synthetic candidate'))
        run = self.w.start(candidate, specialist=['recon', 'js'])
        packet = self.w.claim(run)
        draft = dict(
            role=packet['role'], packet_digest=packet['packet_digest'], decision='needs_evidence',
            reason='The observed value lacks context.', limitations='Synthetic only.',
            evidence_refs=[dict(evidence=self.e, quote='Content-Type: text/html')],
        )
        self.w.submit(packet['task_id'], draft)
        self.assertEqual(self.w.row('workflow_runs', run)['state'], 'needs_review')
        self.assertRaises(ValueError, self.w.claim, run)
        tasks = [task for task in self.w.status()['tasks'] if task['run'] == run]
        self.assertEqual({task['stage']: task['state'] for task in tasks},
                         {'web_recon': 'done', 'web_js': 'pending'})

    def test_snapshot_rejects_other_project(self):
        snapshot = self.path.with_name('snapshot.json')
        snapshot.write_text(json.dumps(self.w.publish()), encoding='utf-8')
        self.assertEqual(Reader(snapshot, 'demo').overview()['project']['project'], 'demo')
        with self.assertRaisesRegex(ValueError, 'another project'):
            Reader(snapshot, 'other').overview()

    def test_snapshot_context_is_scoped_and_omits_evidence_text(self):
        ledger = self.w.l
        asset = ledger.get('reviews', self.rev)['asset']
        other = ledger.review(asset, 'Different scenario')
        unrelated = ledger.evidence(other, 'Unrelated fixture body', 'supporting', 'Different artifact')
        ledger.coverage(self.rev, 'reviewed', 'Operator note stays local to the published file.')
        packet = self.w.claim(self.r)
        snapshot = self.path.with_name('snapshot.json')
        snapshot.write_text(json.dumps(self.w.publish(include_text=True)), encoding='utf-8')
        reader = Reader(snapshot, 'demo')

        context = reader.review_context(self.rev, limit=1)
        self.assertEqual(context['asset']['id'], asset)
        finding = context['findings']['records'][0]
        self.assertEqual(finding['bound_evidence_ids'], [self.e])
        self.assertEqual(finding['workflow']['task']['id'], packet['task_id'])
        self.assertEqual(finding['workflow']['task']['state'], 'claimed')
        self.assertEqual(context['evidence']['records'][0]['digest'], sha('Content-Type: text/html'))
        self.assertEqual(reader.review_context(self.rev, offset=1)['findings'], dict(total=1, records=[]))
        serialized = json.dumps(context)
        for hidden in (unrelated, 'Operator note', 'Content-Type: text/html', self.c['description']):
            self.assertNotIn(hidden, serialized)
        self.assertNotIn('note', reader.list_records('reviews')['records'][0])
        self.assertEqual(reader.overview(metadata_only=True)['workflow']['runs'], 1)
        with self.assertRaisesRegex(ValueError, 'another project'):
            Reader(snapshot, 'other').review_context(self.rev)
        with self.assertRaisesRegex(ValueError, 'Invalid page'):
            reader.review_context(self.rev, limit=51)

if __name__=='__main__': unittest.main()
