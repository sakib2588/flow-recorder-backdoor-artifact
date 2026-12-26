import numpy as np, pathlib, sys; sys.path.insert(0, str(pathlib.Path(__file__).parent)); import tablecheck as t
def q(n=1000, **c): d = dict(k=np.ones(n), o=np.zeros(n), tcp=np.ones(n, bool), syn=np.ones(n, bool), ttl=np.zeros(n), window=np.full(n, 512), flags=np.full(n, 2)); d.update(c); return d
W = dict(ttl=t.OUT, window=t.IN, flags=t.IN); v = lambda d: t.verdict(t.cells("t", d, W))
assert v(q()) == "SUPPORTED"; assert v(q(ttl=np.full(1000, 64))) == "NOT SUPPORTED"; h = np.zeros(1000); h[:500] = 64; assert v(q(ttl=h)) == "PARTLY"; assert v(q(window=np.zeros(1000))) == "NOT SUPPORTED"
s = np.ones(1000, bool); s[:300] = False; w = np.full(1000, 512); w[:300] = 0; assert v(q(syn=s, window=w)) == "SUPPORTED", "a reset with window 0 must not count"
o = np.zeros(1000); o[:400] = 1; x = np.zeros(1000); x[:400] = 32; assert v(q(o=o, ttl=x)) == "SUPPORTED", "flows with a reply are not judged"
assert v(q(n=50)) == "PARTLY"; print("all 7 checks pass")
