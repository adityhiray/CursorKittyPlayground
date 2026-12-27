import unittest, random
from kitty.physics import Pet, Platform, make_platforms, subtract_interval
B=(0,0,800,600)
class PhysicsTests(unittest.TestCase):
    def test_occlusion(self):
        p=make_platforms([("front",200,80,200,200),("back",100,120,400,300)],B)
        back=[a for a in p if a.id.startswith("back:")]
        self.assertEqual([(a.left,a.right) for a in back],[(100,200),(400,500)])
    def test_falls_onto_top(self):
        p=Pet(300,100)
        platforms=[Platform("window",200,400,250),Platform("floor",0,800,600)]
        for _ in range(90): p.step(1/60,platforms,B,(750,5),mode="pause")
        self.assertTrue(p.grounded);self.assertEqual(p.y,250)
    def test_removed_window(self):
        p=Pet(300,250,grounded=True,support="window")
        floor=[Platform("floor",0,800,600)]
        for _ in range(100): p.step(1/60,floor,B,(750,5),mode="pause")
        self.assertTrue(p.grounded);self.assertEqual(p.y,600)
    def test_reachable_jump(self):
        p=Pet(300,400,grounded=True,support="a")
        platforms=[Platform("a",0,600,400),Platform("b",400,780,300),Platform("floor",0,800,600)]
        for _ in range(150):
            p.step(1/60,platforms,B,(500,280),mode="chase",rng=random.Random(1))
            if p.grounded and p.support=="b": break
        self.assertEqual(p.support,"b")
    def test_rest_states(self):
        p=Pet(300,600,grounded=True,support="floor")
        floor=[Platform("floor",0,800,600)]
        for _ in range(150): p.step(1/60,floor,B,(0,0),mode="pause")
        self.assertEqual(p.state,"sit")
        for _ in range(450): p.step(1/60,floor,B,(0,0),mode="pause")
        self.assertEqual(p.state,"sleep")
    def test_unreachable(self):
        p=Pet(100,600)
        self.assertIsNone(p.landing_plan(Platform("high",0,200,100),100,190))
    def test_never_walks_off(self):
        p=Pet(100,300,grounded=True,support="a")
        for _ in range(240):
            p.step(1/60,[Platform("a",30,180,300),Platform("floor",0,800,600)],B,(500,290),mode="chase")
            self.assertGreaterEqual(p.x,0)
            self.assertLessEqual(p.x,800)
            self.assertLessEqual(p.y,600)
if __name__=="__main__":unittest.main()
