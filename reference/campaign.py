"""Fixed seed native differential test. Only synthetic inputs and /bin/true."""
import errno, hashlib, json, os, pathlib, random, subprocess, sys, tempfile
from model import predict, Rewrite
SEED=712093

def main(out):
    if os.uname().machine!='x86_64' or os.sysconf('SC_PAGE_SIZE')!=4096: raise SystemExit('unsupported profile')
    here=pathlib.Path(__file__).resolve().parent
    rng=random.Random(SEED); rows=[]
    with tempfile.TemporaryDirectory(prefix='eb7-') as td:
        d=pathlib.Path(td); helper=d/'probe'
        subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-O2',str(here/'probe.c'),'-o',str(helper)],check=True)
        targets=[('/bin/true',[])]
        alias=d/('t'*210); alias.symlink_to('/bin/true'); targets.append((str(alias),[]))
        prev=str(alias); chain=[]
        for i in range(1,5):
            p=d/('s'*i); opt='z z' if i%2==0 else None
            p.write_text('#!'+prev+(' '+opt if opt else '')+'\n'); p.chmod(0o700)
            chain=[Rewrite(len(os.fsencode(prev)),len(opt) if opt else None)]+chain
            targets.append((str(p),chain));prev=str(p)
        cases=[]
        for i in range(48):
            stack=rng.choice([524288,1048576,2097152,8388608,33554432]); t=rng.randrange(len(targets)); a0=rng.choice([None,0,17,32767,131071,131072]); a=[] if a0 is None else [(rng.choice([0,7,511,4095,65535,131072]),rng.randrange(1,35))]; e=[(rng.choice([0,15,1023,8191,65535,131071,131072]),rng.randrange(1,45))];cases.append(('broad',stack,t,a0,a,e))
        for t,(path,chain) in enumerate(targets):
            for a0 in [None,17,1000]:
                for delta in [-1,0,1]:
                    cost=len(os.fsencode(path))+1+(0 if a0 is None else a0)+1+8
                    second=131072+delta-cost-(65535+9)-9
                    cases.append(('initial_boundary',524288,t,a0,[],[(65535,1),(second,1)]))
        for t in [0,2,5]:
            for size in [131071,131072]:
                cases.append(('single_arg',8388608,t,4,[(size,1)],[]));cases.append(('single_env',8388608,t,4,[],[(size,1)]))
        for n in [14000,14500,15000,232000,233000,699000,700000]:
            stack=524288 if n<20000 else 8388608 if n<300000 else 33554432
            cases.append(('pointer_heavy',stack,0,4,[(0,n)],[]))
        for i,(mode,stack,t,a0,a,e) in enumerate(cases):
            path,chain=targets[t]; pred=predict(stack_bytes=stack,path_bytes=len(os.fsencode(path)),argv0_bytes=a0,tail=a,env=e,chain=chain)
            cmd=[str(helper),str(stack),path,'none' if a0 is None else str(a0),'--']
            for key,groups in [('a',a),('e',e)]:
                for n,k in groups:cmd.extend([key,str(n),str(k)])
            try:
                p=subprocess.run(cmd,env={},capture_output=True,timeout=8,check=True); raw=json.loads(p.stdout)
                observed='over_budget' if raw['errno']==errno.E2BIG and raw['exit']==111 else 'within_budget' if raw=={'errno':0,'exit':0,'signal':0} else 'unexpected'
            except (subprocess.SubprocessError,ValueError) as ex:
                raw={'helper_error':type(ex).__name__}; observed='unexpected'
            rows.append(dict(mode=mode,target=t,stack_bytes=stack,path_bytes=len(os.fsencode(path)),argv0_bytes=a0,tail=a,env=e,chain=[vars(c) for c in chain],prediction=pred,observed=observed,raw=raw))
            if (i+1)%25==0:print(f'{i+1}/{len(cases)}',flush=True)
    summary={m:{'n':sum(x['mode']==m for x in rows),'matches':sum(x['mode']==m and x['prediction']['verdict']==x['observed'] for x in rows),'over_budget':sum(x['mode']==m and x['observed']=='over_budget' for x in rows),'unexpected':sum(x['mode']==m and x['observed']=='unexpected' for x in rows)} for m in sorted({x['mode'] for x in rows})}
    result=dict(seed=SEED,kernel=os.uname().release,arch=os.uname().machine,page_bytes=4096,model_sha256=hashlib.sha256((here/'model.py').read_bytes()).hexdigest(),summary=summary,cases=rows)
    with open(out,'x') as f:json.dump(result,f,indent=2);f.write('\n')
    print(summary)
    for x in rows:
        if x['prediction']['verdict']!=x['observed']:print('MISMATCH',x)
    return int(any(x['prediction']['verdict']!=x['observed'] for x in rows))
if __name__=='__main__':sys.exit(main(sys.argv[1]))
