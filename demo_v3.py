"""Complete synthetic workflow without network or LLM. Fixture decisions are not AI results."""
import tempfile,json,argparse
from pathlib import Path
from workflow import Workflow,safe_write
from coverage_ledger import CoverageStore
from core import sha,dump
p=argparse.ArgumentParser();p.add_argument('--output',default='demo-output');a=p.parse_args();root=Path(a.output); root.mkdir(parents=True,exist_ok=True); db=root/'ledger.db'
if db.exists(): p.error('database already exists; use new --output')
w=Workflow(db); l=w.l
l.init('demo-v3','web','synthetic only',['demo.invalid']); asset=l.asset('demo.invalid','application'); review=l.review(asset,'Synthetic header observation'); e=l.evidence(review,'Content-Type: text/html','supporting','Synthetic header list; not a real capture'); CoverageStore(l).record(review,'https://demo.invalid/','transport-headers','reported',evidence=e)
CoverageStore(l).record(review,'https://demo.invalid/','injection','ruled_out',reason='Synthetic fixture; no parameter surface was supplied.')
f=l.candidate(dict(review=review,title='Header inventory observation',category='Configuration',description='Synthetic evidence records a content type; no vulnerability is demonstrated.',author='pentest-web',bindings=[dict(evidence=e,quote='Content-Type: text/html')])); run=w.start(f)
for stage in ('validator','critic','risk','approval','reporter','qa','release'):
    if stage in ('approval','release'): w.operator(run,stage,'synthetic-fixture','Demo approval only; not actual human review'); continue
    t=w.claim(run); d=dict(role=t['role'],packet_digest=t['packet_digest'])
    if stage in ('validator','critic'): d.update(decision='validated',reason='Only the inventory observation is supported; no vulnerability claimed.',limitations='Synthetic evidence only.',evidence_ids=[e])
    elif stage=='risk': d.update(severity='Informational',cvss_vector=None,impact='No demonstrated impact',root_cause='Not established',recommendations='Review requirements before making findings',expected_secure_behavior='Conform to documented requirements',justification='No vulnerability demonstrated',mapping='Not assigned',references='Not verified')
    elif stage=='reporter': d.update(finding_id=f,summary='Synthetic inventory observation only.')
    elif stage=='qa': d.update(decision='pass',issues=[],reason='Fixture draft matches supplied facts.',draft_digest=t['draft_digest'])
    w.submit(t['task_id'],d)
    safe_write(root/(stage+'-packet.json'),dump(t)); safe_write(root/(stage+'-result.json'),dump(d))
safe_write(root/'report.md',w.report(run)); safe_write(root/'status.json',dump(w.status())); w.close(); print(dump(dict(run=run,report=str(root/'report.md'),notice='Synthetic fixture; no AI or network calls')))
