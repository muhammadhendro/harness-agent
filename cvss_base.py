"""CVSS v3.1 base-only score (FIRST formula). No temporal/environmental or v4.0 score."""
from decimal import Decimal as D, ROUND_CEILING

def score(vector):
    if vector is None or vector.startswith('CVSS:4.0/'): return None
    if not vector.startswith('CVSS:3.1/'): raise ValueError('not a CVSS 3.1 vector')
    parts=[x.split(':') for x in vector.split('/')[1:]]
    if any(len(x)!=2 for x in parts): raise ValueError('malformed metric')
    m=dict(parts)
    if len(m)!=len(parts) or set(m)!=set('AV AC PR UI S C I A'.split()): raise ValueError('only complete v3.1 base vectors supported')
    weights={'AV':{'N':'.85','A':'.62','L':'.55','P':'.2'},'AC':{'L':'.77','H':'.44'},'UI':{'N':'.85','R':'.62'},'C':{'H':'.56','L':'.22','N':'0'},'I':{'H':'.56','L':'.22','N':'0'},'A':{'H':'.56','L':'.22','N':'0'}}
    try:
        if m['S'] not in ('U','C'): raise KeyError('S')
        w={k:D(v[m[k]]) for k,v in weights.items()}; pr=D(({'N':'.85','L':'.62','H':'.27'} if m['S']=='U' else {'N':'.85','L':'.68','H':'.5'})[m['PR']])
    except KeyError as e: raise ValueError('invalid base metric') from e
    iss=1-(1-w['C'])*(1-w['I'])*(1-w['A']); impact=D('6.42')*iss if m['S']=='U' else D('7.52')*(iss-D('.029'))-D('3.25')*(iss-D('.02'))**15
    if impact<=0: return 0.0
    exploit=D('8.22')*w['AV']*w['AC']*pr*w['UI']; raw=min(D(10),(impact+exploit)*(D('1.08') if m['S']=='C' else 1)); return float(raw.quantize(D('.1'),rounding=ROUND_CEILING))
