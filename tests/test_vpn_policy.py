import unittest
from vpn_policy import decide

NOW=1000
def node(name, region, vals, ident=None):
    return {'id':ident or name,'name':name,'region':region,'probe':'same-probe',
            'samples':[{'at':NOW-30+i*10,'ms':v} for i,v in enumerate(vals)]}

class PolicyTests(unittest.TestCase):
    def setUp(self): self.current=node('Japan 02','JP',[500,520,510])
    def test_clear_repeated_gain(self):
        self.assertEqual(decide(self.current,[node('Japan 01','JP',[200,210,220])],NOW,0),'Japan 01')
    def test_excludes_hong_kong_even_with_wrong_region(self):
        self.assertIsNone(decide(self.current,[node('香港 HK','JP',[5,5,5])],NOW,0))
    def test_excludes_hk_codes_with_numbers_even_if_region_mislabeled(self):
        for name in ('HK01', 'HK-02', 'HKG03', '🇭🇰 04'):
            with self.subTest(name=name):
                self.assertIsNone(decide(self.current,[node(name,'JP',[5,5,5])],NOW,0))
                self.assertIsNone(decide(node(name,'JP',[500]*3),[node('JP 01','JP',[5]*3)],NOW,0))
    def test_excludes_other_or_unknown_region(self):
        self.assertIsNone(decide(self.current,[node('US','US',[5,5,5]),node('unknown',None,[5,5,5])],NOW,0))
    def test_small_or_inconsistent_difference(self):
        self.assertIsNone(decide(self.current,[node('small','JP',[450,460,450]),node('unstable','JP',[5,5,505])],NOW,0))
    def test_incomplete_failures_and_cooldown(self):
        self.assertIsNone(decide(self.current,[node('bad','JP',[0,10,10]),node('few','JP',[10,10])],NOW,0))
        self.assertIsNone(decide(self.current,[node('good','JP',[5,5,5])],NOW,NOW-1))
    def test_current_hong_kong_or_unknown(self):
        self.assertIsNone(decide(node('Hong Kong','HK',[500]*3),[node('Japan','JP',[5]*3)],NOW,0))
        self.assertIsNone(decide(node('unknown',None,[500]*3),[node('Japan','JP',[5]*3)],NOW,0))
    def test_unmatched_probe_or_measurement_times(self):
        candidate=node('Japan','JP',[5]*3);candidate['probe']='different'
        self.assertIsNone(decide(self.current,[candidate],NOW,0))
        candidate['probe']='same-probe'
        for s in candidate['samples']: s['at']-=40
        self.assertIsNone(decide(self.current,[candidate],NOW,0))

if __name__=='__main__': unittest.main()
