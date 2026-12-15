import subprocess, unittest
from cli_campaign import parse_cli, plan
from model import predict

class CliCampaignTests(unittest.TestCase):
    def test_plan(self):
        self.assertEqual(plan(None,[],[(7,3)]),b'argv0 none\nenv-mode explicit\nenv 7 3\n')
    def test_parse(self):
        exp=predict(stack_bytes=8388608,path_bytes=9,argv0_bytes=4,tail=[(0,100000)])
        fields=dict(exp)
        fields.update(verdict='WithinBudget',causes='[]',synthetic_argv0='false',chain='resolved',rewrites=0)
        raw=''.join(f'{k}={v}\n' for k,v in fields.items()).encode()
        got,_=parse_cli(subprocess.CompletedProcess([],0,raw,b''))
        self.assertEqual(got,exp)
        with self.assertRaises(ValueError):parse_cli(subprocess.CompletedProcess([],2,raw,b''))
        with self.assertRaises(ValueError):parse_cli(subprocess.CompletedProcess([],0,raw,b'error'))
    def test_duplicate(self):
        with self.assertRaises(ValueError):parse_cli(subprocess.CompletedProcess([],0,b'verdict=WithinBudget\nverdict=WithinBudget\n',b''))
