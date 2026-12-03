"""Offline evidence ledger. No target connections, subprocesses or scanner execution."""
import argparse, hashlib, json, sqlite3, uuid, re
from pathlib import Path
from datetime import datetime, timezone

def ident(p): return p+'-'+uuid.uuid4().hex[:16]
def sha(s): return hashlib.sha256(s.encode('utf-8')).hexdigest()
def now(): return datetime.now(timezone.utc).isoformat()
def require(ok, msg):
    if not ok: raise ValueError(msg)
def nonempty(s): return isinstance(s,str) and bool(s.strip())
def dump(x): return json.dumps(x,ensure_ascii=False,indent=2)

def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(',', ':'), ensure_ascii=False)

def digest(x):
    return sha(canonical(x))

SCHEMA='''
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS assets(id TEXT PRIMARY KEY,label TEXT UNIQUE NOT NULL,kind TEXT NOT NULL,parent TEXT REFERENCES assets(id));
CREATE TABLE IF NOT EXISTS reviews(id TEXT PRIMARY KEY,asset TEXT NOT NULL REFERENCES assets(id),scenario TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'not_tested',note TEXT NOT NULL DEFAULT '',UNIQUE(asset,scenario));
CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY,review TEXT NOT NULL REFERENCES reviews(id),role TEXT NOT NULL,caption TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings(id TEXT PRIMARY KEY,review TEXT NOT NULL REFERENCES reviews(id),title TEXT NOT NULL,category TEXT NOT NULL,description TEXT NOT NULL,author TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'candidate',version INTEGER NOT NULL DEFAULT 1,validation TEXT,risk TEXT,approval TEXT);
CREATE TABLE IF NOT EXISTS bindings(finding TEXT REFERENCES findings(id),evidence TEXT REFERENCES evidence(id),quote TEXT NOT NULL,PRIMARY KEY(finding,evidence));
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY,entity TEXT NOT NULL,action TEXT NOT NULL,detail TEXT NOT NULL,at TEXT NOT NULL);
'''
class Ledger:
    def __init__(self,path):
        self.db=sqlite3.connect(path); self.db.row_factory=sqlite3.Row
        self.db.execute('PRAGMA foreign_keys=ON'); self.db.executescript(SCHEMA)
    def close(self): self.db.close()
    def rows(self,q,args=()): return [dict(r) for r in self.db.execute(q,args)]
    def get(self,t,i):
        require(t in {'assets','reviews','evidence','findings'},'bad table'); r=self.rows(f'SELECT * FROM {t} WHERE id=?',(i,)); require(len(r)==1,'unknown '+t+' ID'); return r[0]
    def event(self,i,a,d=''): self.db.execute('INSERT INTO events(entity,action,detail,at) VALUES(?,?,?,?)',(i,a,d,now()))
    def init(self,project,kind,authorization,scope):
        require(kind in {'web','mobile','infra','api','code','redteam'},'invalid assessment type'); require(nonempty(authorization) and isinstance(scope,list) and scope and all(nonempty(s) for s in scope),'authorization and explicit asset labels required')
        require(not self.rows('SELECT * FROM meta'),'already initialized')
        with self.db:
            for k,v in dict(project=project,kind=kind,authorization=authorization,scope=scope).items(): self.db.execute('INSERT INTO meta VALUES(?,?)',(k,dump(v)))
            self.event(project,'initialized')
    def meta(self):
        m={r['key']:json.loads(r['value']) for r in self.rows('SELECT * FROM meta')}; require('scope' in m,'initialize project first'); return m
    def asset(self,label,kind,parent=None):
        require(label in self.meta()['scope'],'asset must exactly match operator-approved label'); require(nonempty(kind),'asset kind required')
        if parent: self.get('assets',parent)
        i=ident('AST')
        with self.db: self.db.execute('INSERT INTO assets VALUES(?,?,?,?)',(i,label,kind,parent)); self.event(i,'asset')
        return i
    def review(self,asset,scenario):
        self.get('assets',asset); require(nonempty(scenario),'scenario required'); i=ident('REV')
        with self.db: self.db.execute('INSERT INTO reviews(id,asset,scenario) VALUES(?,?,?)',(i,asset,scenario)); self.event(i,'review')
        return i
    def evidence(self,review,body,role,caption):
        self.get('reviews',review); require(role in {'baseline','proof','verification','supporting'},'invalid evidence role'); require(nonempty(body) and len(body.encode())<=262144 and nonempty(caption),'nonempty sanitized text <=256 KiB and caption required'); i=ident('EVD')
        with self.db: self.db.execute('INSERT INTO evidence VALUES(?,?,?,?,?,?)',(i,review,role,caption,body,sha(body))); self.event(i,'sanitized_evidence')
        return i
    def checked(self,i):
        e=self.get('evidence',i); require(sha(e['body'])==e['digest'],'evidence hash mismatch'); return e
    def verify(self,i):
        f=self.get('findings',i); b=self.rows('SELECT * FROM bindings WHERE finding=?',(i,)); require(b,'no evidence'); result=[]
        for x in b:
            e=self.checked(x['evidence']); require(e['review']==f['review'] and nonempty(x['quote']) and x['quote'] in e['body'],'invalid evidence binding'); result.append(dict(x,role=e['role'],caption=e['caption'],digest=e['digest']))
        return result
    def candidate(self,d):
        for k in ('review','title','category','description','author'): require(nonempty(d.get(k)),k+' required')
        self.get('reviews',d['review']); require(isinstance(d.get('bindings'),list) and d['bindings'],'bindings required'); i=ident('FND')
        with self.db:
            self.db.execute('INSERT INTO findings(id,review,title,category,description,author) VALUES(?,?,?,?,?,?)',(i,*(d[k] for k in ('review','title','category','description','author'))))
            for b in d['bindings']: self.db.execute('INSERT INTO bindings VALUES(?,?,?)',(i,b['evidence'],b['quote']))
            self.verify(i); self.event(i,'candidate')
        return i
    def legacy_guard(self,i):
        if self.rows("SELECT name FROM sqlite_master WHERE type='table' AND name='workflow_runs'"):
            require(not self.rows("SELECT id FROM workflow_runs WHERE finding=?",(i,)),"managed by v3 workflow; use workflow.py")
    def validate(self,i,d):
        self.legacy_guard(i)
        with self.db:
            self.db.execute('BEGIN IMMEDIATE'); f=self.get('findings',i); b=self.verify(i)
            require(f['state'] in {'candidate','needs_evidence'},'not awaiting validation'); require(d.get('version')==f['version'],'stale version')
            require(nonempty(d.get('reviewer')) and d['reviewer'].casefold()!=f['author'].casefold(),'different reviewer required')
            require(d.get('decision') in {'validated','rejected','needs_evidence'} and nonempty(d.get('reason')) and nonempty(d.get('limitations')),'decision, reasoning and limitations required')
            require(isinstance(d.get('evidence_ids'),list) and set(d['evidence_ids'])=={x['evidence'] for x in b},'review must reference all bound evidence')
            self.db.execute('UPDATE findings SET state=?,validation=?,risk=NULL,approval=NULL WHERE id=?',(d['decision'],dump(d),i)); self.event(i,'technical_review',d['reviewer'])
    def risk(self,i,d):
        self.legacy_guard(i)
        with self.db:
            self.db.execute('BEGIN IMMEDIATE'); f=self.get('findings',i); self.verify(i); require(f['state']=='validated' and d.get('version')==f['version'],'validated current finding required')
            require(d.get('severity') in {'Informational','Low','Medium','High','Critical','Unrated'},'invalid severity')
            for k in ('analyst','impact','root_cause','recommendations','expected_secure_behavior','justification','mapping','references'): require(nonempty(d.get(k)),k+' required')
            v=d.get('cvss_vector'); require(v is None or isinstance(v,str) and v.startswith(('CVSS:3.1/','CVSS:4.0/')),'CVSS vector format invalid')
            self.db.execute("UPDATE findings SET state='risk_assessed',risk=? WHERE id=?",(dump(d),i)); self.event(i,'risk_review',d['analyst'])
    def approve(self,i,operator,note):
        self.legacy_guard(i)
        with self.db:
            self.db.execute('BEGIN IMMEDIATE'); f=self.get('findings',i); self.verify(i); require(f['state']=='risk_assessed','risk assessment required'); require(nonempty(operator) and nonempty(note),'operator and note required')
            self.db.execute("UPDATE findings SET state='approved',approval=? WHERE id=?",(dump(dict(operator=operator,note=note,version=f['version'])),i)); self.event(i,'operator_approved',operator)
    def coverage(self,i,status,note):
        self.get('reviews',i); require(status in {'not_tested','reviewed','blocked','not_applicable'},'invalid status'); require(nonempty(note),'rationale required')
        if status=='reviewed':
            e=self.rows('SELECT id FROM evidence WHERE review=?',(i,)); require(e,'evidence required'); [self.checked(x['id']) for x in e]
        with self.db:
            self._update_coverage(i, status, note)

    def _update_coverage(self, review, status, note):
        self.db.execute('UPDATE reviews SET status=?,note=? WHERE id=?', (status, note, review))
        self.event(review, 'coverage', status)

    @staticmethod
    def coverage_summary(reviews):
        applicable = sum(review['status'] != 'not_applicable' for review in reviews)
        reviewed = sum(review['status'] == 'reviewed' for review in reviews)
        return dict(reviewed=reviewed, applicable=applicable,
                    percent=round(100 * reviewed / applicable, 1) if applicable else None)

    def snapshot(self,include_text=False,approved_only=False):
        m=self.meta(); m.pop('authorization'); assets=self.rows('SELECT * FROM assets'); reviews=self.rows('SELECT * FROM reviews'); fs=self.rows('SELECT * FROM findings'+(" WHERE state='approved'" if approved_only else ''))
        for f in fs:
            f['bindings']=self.verify(f['id'])
            for k in ('validation','risk','approval'):
                if f[k]: f[k]=json.loads(f[k])
        ev=[]
        for x in self.rows('SELECT id FROM evidence'):
            e=self.checked(x['id']);
            if not include_text: e.pop('body')
            ev.append(e)
        return dict(project=m,assets=assets,reviews=reviews,findings=fs,evidence=ev,coverage=self.coverage_summary(reviews),events=self.rows('SELECT * FROM events'))
    def report(self):
        s=self.snapshot(approved_only=True); lines=['# Security Assessment Report',f"Project: {s['project']['project']}",f"Coverage: {s['coverage']['reviewed']}/{s['coverage']['applicable']} registered applicable scenarios",'Only operator-approved findings are included. Coverage does not imply security.']
        for f in s['findings']:
            r=f['risk']; a=self.get('assets',self.get('reviews',f['review'])['asset']); lines += ['',f"## {f['id']} — {f['title']}",f"Category: {f['category']} | Severity: {r['severity']} | Asset: {a['label']}",'### Description',f['description'],'### Evidence / Proof of Concept']
            for b in f['bindings']: lines += [f"- {b['evidence']} ({b['role']}): {b['caption']}", '  > '+b['quote'].replace('\n','\n  > ')]
            for label,key in [('Impact','impact'),('Root Cause','root_cause'),('Recommendations','recommendations'),('Expected Secure Behavior','expected_secure_behavior'),('Severity Justification','justification'),('Mapping','mapping'),('References','references')]: lines += ['### '+label,r[key]]
            lines += ['### CVSS vector (operator-reviewed; not calculated)',r.get('cvss_vector') or 'Not assigned','### Validation limitations',f['validation']['limitations'],'### Conclusion',f['approval']['note']]
        return '\n\n'.join(lines)+'\n'

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--db',required=True); s=p.add_subparsers(dest='cmd',required=True)
    def cmd(name,*args):
        x=s.add_parser(name)
        for a in args: x.add_argument(a)
        return x
    cmd('init','json_file'); x=cmd('asset','label','kind'); x.add_argument('--parent'); cmd('review','asset','scenario'); x=cmd('evidence','review','file','role','caption'); x.add_argument('--sanitized',action='store_true',required=True)
    cmd('candidate','json_file'); cmd('validate','finding','json_file'); cmd('risk','finding','json_file'); cmd('approve','finding','operator','note'); cmd('coverage','review','status','note'); x=cmd('snapshot','output'); x.add_argument('--include-text',action='store_true'); cmd('report','output')
    a=p.parse_args(); l=Ledger(a.db)
    def load(f): return json.loads(Path(f).read_text(encoding='utf-8-sig'))
    def confirm(): require(input('Operator: type CONFIRM to record this action: ')=='CONFIRM','cancelled')
    try:
        c=a.cmd; result=None
        if c=='init': result=l.init(**load(a.json_file))
        elif c=='asset': result=l.asset(a.label,a.kind,a.parent)
        elif c=='review': result=l.review(a.asset,a.scenario)
        elif c=='evidence': result=l.evidence(a.review,Path(a.file).read_text(encoding='utf-8-sig'),a.role,a.caption)
        elif c=='candidate': result=l.candidate(load(a.json_file))
        elif c in {'validate','risk'}: confirm(); result=getattr(l,c)(a.finding,load(a.json_file))
        elif c=='approve': confirm(); result=l.approve(a.finding,a.operator,a.note)
        elif c=='coverage': result=l.coverage(a.review,a.status,a.note)
        elif c=='snapshot':
            if a.include_text: confirm()
            Path(a.output).write_text(dump(l.snapshot(a.include_text)),encoding='utf-8'); result=a.output
        elif c=='report': Path(a.output).write_text(l.report(),encoding='utf-8'); result=a.output
        print(dump(result if result is not None else {'ok':True}))
    except (ValueError,KeyError,TypeError,sqlite3.Error,OSError,EOFError) as e: p.exit(1,str(e)+'\n')
    finally: l.close()
if __name__=='__main__': main()
