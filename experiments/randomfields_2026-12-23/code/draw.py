"""Draws the random drop lists of RULES.md: 22 of the 45 inputs that no edit of the battery reaches, one draw per seed."""
import numpy as np, pathlib
H = pathlib.Path(__file__).parent; cols = (H / "cols.txt").read_text().strip().split("|")
reach = [c.strip() for c in pathlib.Path("experiments/fill_2026-12-23/code/lists/reach_pruned_drop.txt").read_text().split(",")]
assert len(cols) == 67 and len(reach) == 22 and all(c in cols for c in reach); rest = [c for c in cols if c not in reach]
for s in (5521, 3989, 8191):
    d = sorted(np.random.default_rng([s, 2212]).choice(rest, 22, replace=False)); (H / f"lists/random22_{s}.txt").write_text(",".join(d)); print(s, len(rest), d[:6])
