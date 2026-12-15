import unittest
from model import predict, Rewrite, FLOOR, CAP, SINGLE, MAX_COUNT

class ModelTests(unittest.TestCase):
    def p(self, **kw):
        return predict(**(dict(stack_bytes=8*1024**2,path_bytes=9,argv0_bytes=4)|kw))
    def test_stack(self):
        for s,b in [(0,FLOOR),(512*1024,FLOOR),(1024**2,262144),(8*1024**2,2097152),(24*1024**2,CAP),(None,CAP)]:
            self.assertEqual(self.p(stack_bytes=s)['budget_bytes'],b)
    def test_single(self):
        self.assertEqual(self.p(tail=[(SINGLE-1,1)])['verdict'],'within_budget')
        self.assertIn('argument_string',self.p(tail=[(SINGLE,1)])['causes'])
        self.assertIn('environment_string',self.p(env=[(SINGLE,1)])['causes'])
    def test_empty(self):
        self.assertEqual(self.p(argv0_bytes=None)['peak_bytes'],19)
        self.assertEqual(self.p(argv0_bytes=0)['peak_bytes'],19)
        self.assertTrue(self.p(argv0_bytes=None)['synthetic_argv0'])
    def test_count(self):
        self.assertEqual(self.p(tail=[(0,100000)])['peak_bytes'],900023)
        self.assertIn('vector_count',self.p(tail=[(0,MAX_COUNT)])['causes'])
    def test_boundary(self):
        for delta,verdict in [(-1,'within_budget'),(0,'within_budget'),(1,'over_budget')]:
            self.assertEqual(self.p(stack_bytes=0,tail=[(FLOOR-23-9+delta,1)])['verdict'],verdict)
    def test_rewrites(self):
        self.assertEqual(self.p(chain=[Rewrite(10,3),Rewrite(8)])['stages_bytes'],[23,43,52])
        self.assertEqual(self.p(argv0_bytes=None,chain=[Rewrite(10)])['stages_bytes'],[19,39])
    def test_unknown(self):
        self.assertEqual(self.p(chain=None)['verdict'],'unknown')
        self.assertEqual(self.p(chain=None,env=[(SINGLE,1)])['verdict'],'over_budget')
    def test_invalid(self):
        for kw in [dict(stack_bytes=-1),dict(path_bytes=0),dict(argv0_bytes=None,tail=[(0,1)]),dict(env=[(True,1)]),dict(env=[(0,0)]),dict(chain=[Rewrite(1)]*5),dict(chain=[Rewrite(253,252)])]:
            with self.subTest(kw=kw),self.assertRaises(ValueError):self.p(**kw)
    def test_group_equivalence(self):
        self.assertEqual(self.p(tail=[(3,5)]),self.p(tail=[(3,1)]*5))

if __name__=='__main__': unittest.main()
