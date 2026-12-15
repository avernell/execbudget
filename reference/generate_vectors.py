"""Generate deterministic Rust contract fixtures from fixed Python reference."""
import json, pathlib, random
from model import predict, Rewrite, MAX_COUNT, SINGLE
here=pathlib.Path(__file__).resolve().parent
raw=json.loads((here/'results.json').read_text())
rows=[{k:r[k] for k in ('stack_bytes','path_bytes','argv0_bytes','tail','env','chain')} for r in raw['cases']]
rng=random.Random(83021)
for i in range(256):
    chain=None if i%11==0 else [{'interpreter_bytes':rng.randrange(1,180),'option_bytes':rng.choice([None,1,20,50])} for _ in range(i%5)]
    a0=rng.choice([None,0,1,7,131071,131072,2**64-1])
    def groups():return [[rng.choice([0,1,1023,131071,131072,2**64-1]),rng.choice([1,4,10000,MAX_COUNT])] for _ in range(rng.randrange(4))]
    rows.append(dict(stack_bytes=rng.choice([None,0,524288,1048576,8388608,33554432,2**64-1]),path_bytes=rng.randrange(1,4096),argv0_bytes=a0,tail=[] if a0 is None else groups(),env=groups(),chain=chain))
for r in rows:
    p=predict(**(r|{'chain':None if r['chain'] is None else [Rewrite(**c) for c in r['chain']]}))
    r['expected']=p

def opt(x):return 'None' if x is None else f'Some({x})'
def groups(xs):return '&['+','.join(f'Group{{bytes:{n},count:{k}}}' for n,k in xs)+']'
def chain(xs):return 'Chain::Unknown' if xs is None else 'Chain::Resolved(&['+','.join(f'Rewrite{{interpreter_bytes:{c["interpreter_bytes"]},option_bytes:{opt(c["option_bytes"])}}}' for c in xs)+'])'
def name(x):return ''.join(a.title() for a in x.split('_'))
lines=['// Generated from the frozen EXP-007 Python reference.','use execbudget::*;','#[test] fn reference_vectors(){']
for i,r in enumerate(rows):
    p=r['expected']; lines.append(f'    // Vector {i}')
    lines.append(f'    let p=predict(Input{{stack_bytes:{opt(r["stack_bytes"])},path_bytes:{r["path_bytes"]},argv0_bytes:{opt(r["argv0_bytes"])},tail:{groups(r["tail"])},env:{groups(r["env"])},chain:{chain(r["chain"])}}}).unwrap();')
    for k,v in p.items():
        if k=='verdict': expected='Verdict::'+name(v)
        elif k=='causes':expected='vec!['+','.join('Cause::'+name(c) for c in v)+']' if v else 'Vec::<Cause>::new()'
        elif isinstance(v,list):expected='vec!['+','.join(str(n)+'u128' for n in v)+']'
        elif isinstance(v,bool):expected=str(v).lower()
        else:expected=str(v)+('i128' if k=='headroom_bytes' else 'u64' if k in ('budget_bytes','path_bytes') else 'u128')
        lines.append(f'    assert_eq!(p.{k},{expected},"vector {i}: {k}");')
lines.append('}')
(here.parent/'tests/reference_vectors.rs').write_text('\n'.join(lines)+'\n')
(here/'vectors.json').write_text(json.dumps(rows,indent=2)+'\n')
print(f'{len(rows)} fixtures, {len(rows)*len(rows[0]["expected"])} field checks')
