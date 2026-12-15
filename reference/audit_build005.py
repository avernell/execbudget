"""Recheck archived BUILD-005 evidence without running target programs."""
import collections
import hashlib
import json
from pathlib import Path
from model import predict, Rewrite

HERE = Path(__file__).resolve().parent

def require(ok, message):
    if not ok:
        raise ValueError(message)

def audit(path):
    data = json.loads(path.read_text())
    require(data['mode'] == 'cli' and data['seed'] == 505027, 'unexpected campaign')
    require(data['arch'] == 'x86_64' and data['page_bytes'] == 4096, 'profile')
    require(data['model_sha256'] == hashlib.sha256((HERE/'model.py').read_bytes()).hexdigest(), 'model mismatch')
    counts = collections.Counter()
    margins = collections.Counter()
    depths = collections.Counter()
    families = collections.Counter()
    for i, row in enumerate(data['cases']):
        expected = predict(**{k: row[k] for k in ('stack_bytes','path_bytes','argv0_bytes','tail','env')}, chain=[Rewrite(**x) for x in row['chain']])
        require(row['reference'] == expected == row['cli'], f'field mismatch {i}')
        actual = { (0,0,0): 'within_budget', (7,111,0): 'over_budget' }.get(tuple(row['native'][k] for k in ('errno','exit','signal')))
        require(actual == row['observed'] == expected['verdict'], f'native mismatch {i}')
        require(row['cli_exit'] == {'within_budget':0,'over_budget':2}[actual], f'exit mismatch {i}')
        require(all(row[k] is True for k in ('reference_match','cli_reference_match','cli_native_match','chain_match')), f'flag mismatch {i}')
        counts[actual] += 1
        depths[len(row['chain'])] += 1
        families[row['family']] += 1
        if row['family'] == 'peak_boundary':
            margins[expected['headroom_bytes']] += 1
    require(families == {'peak_boundary':36,'pointer':6,'random':24,'single':8}, 'family count')
    require(counts == {'within_budget':46,'over_budget':28}, 'outcomes')
    require(margins == {-1:12,0:12,1:12}, 'boundaries')
    require(len(data['unknown_controls']) == 4 and all(r['match'] is True and r['expected']==r['cli'] for r in data['unknown_controls']), 'unknown controls')
    require(collections.Counter(r['cli']['verdict'] for r in data['unknown_controls']) == {'unknown':2,'over_budget':2}, 'unknown verdict distribution')
    for family, n in families.items():
        s = data['summary'][family]
        require(s['n']==n and s['unexpected']==0 and s['over_budget']==sum(r['family']==family and r['observed']=='over_budget' for r in data['cases']), 'summary count')
        require(all(s[k]==n for k in ('reference_matches','cli_reference_match','cli_native_match','chain_match')), 'summary flags')
    return dict(cases=sum(counts.values()), outcomes=dict(counts), boundary_margins=dict(sorted(margins.items())), rewrite_depths=dict(sorted(depths.items())), unknown_controls=4, report_sha256=hashlib.sha256(path.read_bytes()).hexdigest())

if __name__ == '__main__':
    print(json.dumps(audit(HERE/'build005-native-results.json'), indent=2))
