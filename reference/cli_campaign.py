#!/usr/bin/env python3
"""BUILD-005: fixed new seed, synthetic execve vs CLI; no personal environment."""
import argparse, ast, errno, hashlib, json, os, pathlib, random, resource, subprocess, tempfile
from model import predict, Rewrite
SEED = 505027
CODES = {'WithinBudget': 0, 'OverBudget': 2, 'Unknown': 3}
VERDICTS = {'WithinBudget': 'within_budget', 'OverBudget': 'over_budget', 'Unknown': 'unknown'}
CAUSES = {'VectorCount':'vector_count','ArgumentString':'argument_string','EnvironmentString':'environment_string','InitialAggregate':'initial_aggregate','RewriteAggregate':'rewrite_aggregate'}
FIELDS = ('budget_bytes','argv_bytes','env_bytes','path_bytes','pointer_bytes','argc','envc','peak_bytes','headroom_bytes')

def parse_cli(result):
    if result.stderr: raise ValueError('unexpected CLI stderr')
    data = {}
    for line in result.stdout.decode('ascii').splitlines():
        key, sep, val = line.partition('=')
        if not sep or key in data: raise ValueError('invalid output')
        data[key] = val
    verdict = data['verdict']
    if result.returncode != CODES[verdict]: raise ValueError('exit/verdict mismatch')
    out = {k:int(data[k]) for k in FIELDS}
    out['verdict'] = VERDICTS[verdict]
    out['stages_bytes'] = ast.literal_eval(data['stages_bytes'])
    out['causes'] = [CAUSES[x.strip()] for x in data['causes'][1:-1].split(',') if x.strip()]
    if data['synthetic_argv0'] not in ('true','false'): raise ValueError('invalid bool')
    out['synthetic_argv0'] = data['synthetic_argv0']=='true'
    return out, data

def plan(a0, a, e):
    return ('argv0 '+('none' if a0 is None else str(a0))+'\nenv-mode explicit\n'+''.join(f'{key} {n} {k}\n' for key,groups in [('arg',a),('env',e)] for n,k in groups)).encode('ascii')

def cli_run(binary, path, stack, a0, a, e):
    # Single-threaded test runner; child alone changes its inherited limit.
    def limit(): resource.setrlimit(resource.RLIMIT_STACK,(stack,stack))
    return subprocess.run([str(binary),'--path',path],input=plan(a0,a,e),env={},capture_output=True,timeout=12,preexec_fn=limit)

def native(helper,path,stack,a0,a,e):
    cmd=[str(helper),str(stack),path,'none' if a0 is None else str(a0),'--']
    for key,groups in [('a',a),('e',e)]:
        for n,k in groups: cmd.extend([key,str(n),str(k)])
    raw=json.loads(subprocess.run(cmd,env={},capture_output=True,timeout=12,check=True).stdout)
    obs='over_budget' if raw=={'errno':errno.E2BIG,'exit':111,'signal':0} else 'within_budget' if raw=={'errno':0,'exit':0,'signal':0} else 'unexpected'
    return raw,obs

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('output',type=pathlib.Path)
    mode=ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--binary',type=pathlib.Path);mode.add_argument('--reference-only',action='store_true')
    args=ap.parse_args(); binary=args.binary.resolve(strict=True) if args.binary else None
    if os.uname().machine!='x86_64' or os.sysconf('SC_PAGE_SIZE')!=4096 or os.uname().release.split('.')[0] not in ('6','7'): raise SystemExit('unsupported profile')
    hard=resource.getrlimit(resource.RLIMIT_STACK)[1]
    if hard!=resource.RLIM_INFINITY and hard<33554432: raise SystemExit('stack hard limit below 32 MiB; campaign not run')
    if args.output.exists(): raise SystemExit('output already exists')
    here=pathlib.Path(__file__).resolve().parent; rng=random.Random(SEED);rows=[];unknown=[]
    with tempfile.TemporaryDirectory(prefix='eb5-',dir='/tmp') as td:
        d=pathlib.Path(td);helper=d/'probe'
        subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-O2',str(here/'probe.c'),'-o',str(helper)],check=True)
        alias=d/('a'*180);alias.symlink_to('/bin/true')
        targets=[('/bin/true',[]),(str(alias),[])];prev=str(alias);chain=[]
        for i in range(1,5):
            p=d/('s'*i); opt='z z' if i%2==0 else None
            p.write_text('#!'+prev+(' '+opt if opt else '')+'\n');p.chmod(0o700)
            chain=[Rewrite(len(os.fsencode(prev)),len(opt) if opt else None)]+chain
            targets.append((str(p),chain));prev=str(p)
        cases=[]
        # New randomized inputs, not derived from acceptance boundaries.
        for i in range(24):
            a0=rng.choice([None,0,4,100,131071,131072]);a=[] if a0 is None else [(rng.choice([0,1,511,8191,65535,131072]),rng.randint(1,30)) for _ in range(rng.randrange(3))]
            e=[(rng.choice([0,7,1023,8191,65535,131071,131072]),rng.randint(1,20)) for _ in range(rng.randrange(3))]
            cases.append(('random',rng.choice([524288,1048576,8388608,33554432]),i%6,a0,a,e))
        # Target the peak of all modeled rewrite stages at exact byte boundaries.
        for t,(path,chain) in enumerate(targets):
            for a0 in (None,64):
                stack=524288
                base=predict(stack_bytes=stack,path_bytes=len(os.fsencode(path)),argv0_bytes=a0,env=[(65535,1),(0,1)],chain=chain)
                for delta in (-1,0,1):
                    size=base['budget_bytes']-base['peak_bytes']+delta
                    assert 0<=size<131072
                    cases.append(('peak_boundary',stack,t,a0,[],[(65535,1),(size,1)]))
        for t in (0,5):
            for size in (131071,131072):
                cases.extend([('single',8388608,t,4,[(size,1)],[]),('single',8388608,t,4,[],[(size,1)])])
        for n,stack in [(14500,524288),(14600,524288),(232000,8388608),(233000,8388608),(699000,33554432),(700000,33554432)]: cases.append(('pointer',stack,0,4,[(0,n)],[]))
        for i,(family,stack,t,a0,a,e) in enumerate(cases):
            path,chain=targets[t]; expected=predict(stack_bytes=stack,path_bytes=len(os.fsencode(path)),argv0_bytes=a0,tail=a,env=e,chain=chain)
            raw,obs=native(helper,path,stack,a0,a,e)
            row=dict(family=family,target=t,stack_bytes=stack,path_bytes=len(os.fsencode(path)),argv0_bytes=a0,tail=a,env=e,chain=[vars(x) for x in chain],reference=expected,observed=obs,native=raw,reference_match=expected['verdict']==obs)
            if binary:
                try:
                    result=cli_run(binary,path,stack,a0,a,e); got,data=parse_cli(result)
                    row.update(cli=got,cli_exit=result.returncode,cli_reference_match=got==expected,cli_native_match=got['verdict']==obs,chain_match=data['chain']=='resolved' and int(data['rewrites'])==len(chain))
                except (ValueError,KeyError,TypeError,SyntaxError,subprocess.SubprocessError) as ex:
                    row.update(cli_error=type(ex).__name__,cli_reference_match=False,cli_native_match=False,chain_match=False)
            rows.append(row)
            if (i+1)%20==0:print(f'{i+1}/{len(cases)}',flush=True)
        if binary:
            bad=d/'unknown';bad.write_bytes(b'not an executable\n'); bad.chmod(0o700)
            for path in (str(d/'missing'),str(bad)):
                for e in ([],[(131072,1)]):
                    expected=predict(stack_bytes=8388608,path_bytes=len(os.fsencode(path)),argv0_bytes=4,env=e,chain=None)
                    try:
                        result=cli_run(binary,path,8388608,4,[],e);got,data=parse_cli(result);ok=got==expected and data['chain']=='unknown'
                    except (ValueError,KeyError,TypeError,SyntaxError,subprocess.SubprocessError):ok=False;got=None
                    unknown.append(dict(expected=expected,cli=got,match=ok))
    summary={f:dict(n=sum(r['family']==f for r in rows),reference_matches=sum(r['family']==f and r['reference_match'] for r in rows),over_budget=sum(r['family']==f and r['observed']=='over_budget' for r in rows),unexpected=sum(r['family']==f and r['observed']=='unexpected' for r in rows)) for f in sorted({r['family'] for r in rows})}
    if binary:
        for f,s in summary.items():
            for k in ('cli_reference_match','cli_native_match','chain_match'):s[k]=sum(r['family']==f and r[k] for r in rows)
    result=dict(mode='cli' if binary else 'reference-only',seed=SEED,kernel=os.uname().release,arch=os.uname().machine,page_bytes=4096,model_sha256=hashlib.sha256((here/'model.py').read_bytes()).hexdigest(),binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest() if binary else None,summary=summary,cases=rows,unknown_controls=unknown)
    with args.output.open('x') as f:json.dump(result,f,indent=2);f.write('\n')
    print(json.dumps(summary,indent=2));print('unknown controls:',sum(r['match'] for r in unknown),'/',len(unknown))
    return int(any(not r['reference_match'] or (binary and not all(r[k] for k in ('cli_reference_match','cli_native_match','chain_match'))) for r in rows) or any(not r['match'] for r in unknown))
if __name__=='__main__':raise SystemExit(main())
