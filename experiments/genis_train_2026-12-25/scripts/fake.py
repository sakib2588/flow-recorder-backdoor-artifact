"""Made-up tables with the right shape, to test pair_genis.py. usage: fake.py OUTDIR"""
import sys, numpy as np; r = np.random.default_rng(1); n = 6000; att = r.random(n) < .6; cols = ["IN_PKTS", "MIN_TTL", "MAX_TTL", "IN_BYTES", "TCP_FLAGS"]
X = np.column_stack([r.integers(2, 20, n), np.full(n, 64), np.full(n, 64), r.normal(500 + 900 * att, 200).clip(1), r.integers(0, 31, n)]).astype(np.float32); T = np.tile(X[:, 1:3], 2); T[:, 3] = np.where(att, 65, 64); day = r.integers(1, 3, n).astype(np.int8); t = np.sort(r.uniform(0, 3e7, n))
np.savez(sys.argv[1] + "/genis_nprobe.npz", X=X, T=T, y=att.astype(np.int16), names=np.array(["Benign", "zz"]), cols=np.array(cols), time=t, day=day, val=(~att) & (day == 1) & (r.random(n) < .2), attacker_starts=att, only_attacker=np.array(True))
