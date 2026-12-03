"""Create synthetic local sample with no requests or live targets."""
from pathlib import Path
from core import Ledger,dump
import argparse,json
p=argparse.ArgumentParser(); p.add_argument('--project',default='demo'); a=p.parse_args()
import re
if not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,63}',a.project): p.error('invalid project ID')
base=Path(__file__).resolve().parent/'projects'/a.project; base.mkdir(parents=True,exist_ok=True); (base/'exchange').mkdir(exist_ok=True)
if (base/'ledger.db').exists(): p.error('demo database exists; choose another ID')
l=Ledger(base/'ledger.db'); l.init(a.project,'web','Synthetic local demo only',['demo.invalid'])
ast=l.asset('demo.invalid','application'); rev=l.review(ast,'WSTG-v42-CONF-02 (illustrative; mapping requires operator review)'); e=l.evidence(rev,'Synthetic response headers:\nContent-Type: text/html\nContent-Security-Policy: not configured (synthetic observation)','supporting','Synthetic header inventory; no live HTTP request performed.')
f=l.candidate(dict(review=rev,title='CSP configuration observation',category='Security Misconfiguration',description='Synthetic evidence suggests CSP is not configured; this alone does not demonstrate XSS.',author='pentest-web',bindings=[dict(evidence=e,quote='Content-Security-Policy: not configured (synthetic observation)')]))
validation=dict(version=1,reviewer='pentest-validator',decision='validated',reason='Only the configuration observation is supported.',limitations='Synthetic fixture. No XSS or live impact demonstrated.',evidence_ids=[e]); risk=dict(version=1,analyst='pentest-risk',severity='Informational',cvss_vector=None,impact='No demonstrated exploit impact.',root_cause='Configuration omission in synthetic fixture.',recommendations='Review CSP requirements and deploy an application-appropriate policy.',expected_secure_behavior='CSP aligned with application requirements.',justification='No verified exploit impact; no CVSS assigned.',mapping='CWE / WSTG mapping requires verification for production.',references='https://owasp.org/www-project-web-security-testing-guide/')
for name,data in [('candidate-id',{'finding':f,'review':rev,'evidence':e}),('validation-example',validation),('risk-example',risk)]: (base/(name+'.json')).write_text(dump(data),encoding='utf-8')
(base/'exchange'/'snapshot.json').write_text(dump(l.snapshot(True)),encoding='utf-8'); l.close()
print(dump({'finding':f,'review':rev,'evidence':e,'path':str(base),'state':'candidate'}))
