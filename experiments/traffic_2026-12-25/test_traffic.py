import numpy as np; from traffic import boot
r = np.random.default_rng(0); n = 6000
# all flows alike: interval has no width; independent blocks: width close to the textbook value; class mean gives a small class the same weight
(p, c), (bp, bc), nb, _ = boot(np.ones(n), np.array(["a", "b"] * (n // 2)), np.arange(n) // 60, 500); assert p == c == 1 and np.allclose(bp, 1) and nb == 100
d = (r.random(n) < .4).astype(float); (p, c), (bp, _), nb, _ = boot(d, np.array(["a"] * n), np.arange(n), 1000); assert abs(bp.std() / np.sqrt(.24 / n) - 1) < .1, bp.std()
blk = np.arange(n) // 60; d = np.repeat((r.random(100) < .4).astype(float), 60); (_, _), (bp, _), _, _ = boot(d, np.array(["a"] * n), blk, 1000); assert abs(bp.std() / np.sqrt(d.mean() * (1 - d.mean()) / 100) - 1) < .1
cls = np.array(["a"] * 5000 + ["b"] * 950 + ["c"] * 50); d = np.r_[np.ones(5000), np.zeros(1000)]; (p, c), _, _, per = boot(d, cls, blk, 100); assert abs(p - 5 / 6) < 1e-9 and c == .5 and set(per) == {"a", "b"}
print("4 tests passed")
