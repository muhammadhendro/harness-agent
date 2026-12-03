"""Create a project skeleton and print the ordered runbook for one kind.

No network, no model, no evidence: it writes the directory layout, scope.json, a
greybox config template, initializes the ledger and registers one asset per
scope label so the operator can start at the first review step.
"""
import argparse
import json
import re
from pathlib import Path

from core import Ledger, dump, require

ROOT = Path(__file__).resolve().parent
KINDS = ('web', 'api', 'mobile', 'infra', 'code', 'redteam')
ASSET_KIND = {'web': 'application', 'api': 'api', 'mobile': 'mobile-app',
              'infra': 'host', 'code': 'repository', 'redteam': 'environment'}

SPECIALTIES = {'web': ['recon', 'js', 'authz'], 'api': ['authz'],
               'mobile': ['mobile'], 'infra': ['infra'], 'code': ['code'], 'redteam': []}

RUNBOOK = {
    'web': [
        'Export a HAR from DevTools after clicking every menu while logged in, or list routes.',
        'python -E greybox.py --db {db} --config {greybox} inventory --har {base}/inventory/session.har',
        'python -E greybox.py --db {db} --config {greybox} plan {review} --output {base}/plan.json',
        'python -E greybox.py --db {db} --config {greybox} session --apply',
        'python -E greybox.py --db {db} --config {greybox} run {base}/plan.json            # dry run',
        'python -E greybox.py --db {db} --config {greybox} run {base}/plan.json --apply',
        'python -E greybox.py --db {db} --config {greybox} evidence OBS-... "caption"     # promotes to evidence',
    ],
    'api': [
        'python -E greybox.py --db {db} --config {greybox} inventory --openapi {base}/inventory/openapi.json',
        'python -E greybox.py --db {db} --config {greybox} plan {review} --output {base}/plan.json',
        'python -E greybox.py --db {db} --config {greybox} run {base}/plan.json --apply',
    ],
    'mobile': [
        'Collect sanitized MobSF/static reports into {base}/evidence.',
        'Register one review per MASVS group you actually inspected.',
    ],
    'infra': [
        'Collect inventory, patch and configuration exports into {base}/evidence.',
        'Register one review per CIS/NIST control area you actually inspected.',
    ],
    'code': [
        'Collect source excerpts and SAST output into {base}/evidence.',
        'Register one review per code area (injection, secrets, crypto, ...).',
    ],
    'redteam': [
        'Collect the authorized exercise plan and defensive control evidence.',
        'Register one review per MITRE tactic the defence was evaluated against.',
    ],
}


def scaffold(base, project, kind, scopes, authorization, base_url=None, asset_kind=None):
    require(bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', project)), 'invalid project ID')
    require(kind in KINDS, 'invalid assessment kind')
    require(bool(scopes) and all(isinstance(item, str) and item.strip() for item in scopes),
            'at least one scope label is required')
    require(isinstance(authorization, str) and authorization.strip(), 'authorization reference is required')
    base = Path(base) / 'projects' / project
    for name in ('exchange', 'inventory', 'evidence'):
        (base / name).mkdir(parents=True, exist_ok=True)
    scope_path = base / 'scope.json'
    document = dict(project=project, kind=kind, authorization=authorization.strip(), scope=scopes)
    if scope_path.exists():
        existing = json.loads(scope_path.read_text(encoding='utf-8-sig'))
        require(existing == document, 'project already exists with a different scope or authorization')
    else:
        scope_path.write_text(dump(document), encoding='utf-8')

    ledger = Ledger(base / 'ledger.db')
    try:
        try:
            meta = ledger.meta()
        except ValueError:
            ledger.init(project, kind, authorization.strip(), scopes)
            meta = ledger.meta()
        require(meta['scope'] == scopes and meta['authorization'] == authorization.strip(),
                'ledger belongs to a different scope or authorization')
        known = {row['label']: row['id'] for row in ledger.rows('SELECT label, id FROM assets')}
        for label in scopes:
            if label not in known:
                known[label] = ledger.asset(label, asset_kind or ASSET_KIND[kind])
        created = known
        greybox_path = base / 'greybox.json'
        if base_url and not greybox_path.exists():
            greybox_path.write_text(dump({
                'base_url': base_url,
                'hosts': scopes,
                'path_prefixes': ['/'],
                'authorization_ref': authorization.strip(),
                'auth': {'type': 'none'},
                'allow_methods': ['GET'],
                'rate_per_second': 1,
                'max_requests': 200,
                '_comment': 'Set auth, then copy to greybox.local.json and export credentials in the environment.',
            }), encoding='utf-8')
    finally:
        ledger.close()

    db = str(base / 'ledger.db')
    greybox = str(base / 'greybox.json')
    runbook = [line.format(db=db, greybox=greybox, base=base.as_posix(),
                           review='REV-...', finding='FND-...')
               for line in RUNBOOK[kind]]
    return dict(project=project, kind=kind, base=str(base), db=db,
                assets=created, greybox=greybox if greybox_path.exists() else None,
                specialists=SPECIALTIES[kind], runbook=runbook,
                next_step='core.py review <asset> "<scenario>" for each surface you will examine')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', required=True)
    parser.add_argument('--kind', required=True, choices=KINDS)
    parser.add_argument('--scope', action='append', required=True,
                        help='Exact asset label. Repeat for each in-scope asset.')
    parser.add_argument('--authorization', required=True,
                        help='Engagement reference stored in the ledger; greybox binds to it.')
    parser.add_argument('--base-url', help='Optional base URL for the generated greybox config.')
    parser.add_argument('--asset-kind', help='Override the asset kind for every scope label.')
    parser.add_argument('--base', default=str(ROOT), help='Root directory that holds projects/.')
    args = parser.parse_args()
    try:
        print(dump(scaffold(args.base, args.project, args.kind, args.scope,
                            args.authorization, args.base_url, args.asset_kind)))
    except (ValueError, OSError) as error:
        parser.exit(1, str(error) + '\n')


if __name__ == '__main__':
    main()
