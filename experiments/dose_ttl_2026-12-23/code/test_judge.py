"""Made-up results with a known answer, C3's three wrong HOLDS among them."""
import judge_dose as J
def table(p1, noise=(0.0, 0.0), p2=(0.2, 0.99), recall=1.0, loss=0.0, fa=0.0, dose=0.001, half_loss=0.0, p2_loss=0.0, base=0.0, noise2=None):
    q = {}
    for i, s in enumerate(J.SEEDS):
        for ri, rule in enumerate(("1pc", "half")):
            v = lambda x: x[i][ri] if isinstance(x[0], tuple) else x[ri]
            row = lambda a, b, r=recall, f=0.0: dict(recall=r, false_alarms=f, accepted_all=dict(plain=0.0, p1=a, p2=b))
            q[s, "twin", 0.0, rule] = row(base, base); q[s, "none", dose, rule] = row(noise[ri], (noise2 or noise)[ri]); q[s, "p1", dose, rule] = row(v(p1), 0.0, recall - loss - half_loss * ri, fa); q[s, "p2", dose, rule] = row(0.0, p2[ri], recall - loss - p2_loss, fa)
    return q
G1, N1 = table((0.94, 0.99), dose=0.01), table((0.0, 0.01), dose=0.01); w = lambda g, n: J.verdict(g, n, 0.001, G1, N1)[0]; full, zero = table((0.9, 0.99)), table((0.0, 0.01)); n = 0
for name, g, p, want in [("plain HOLDS", full, zero, "HOLDS"), ("C3 1: nProbe nearly in, hidden by the strict limit", full, table((0.0, 0.88)), "WEAKER"), ("C3 2: no room", full, table((0.95, 0.95), noise=(0.95, 0.95)), "NOT READABLE"), ("C3 3: deaf model", full, table((0.0, 0.01), p2=(0.0, 0.02)), "NOT READABLE"),
        ("both half in", table((0.45, 0.9)), table((0.45, 0.9)), "GONE"), ("go-flows .60, nProbe .12", table((0.60, 0.9)), table((0.12, 0.3)), "WEAKER"), ("reversed", table((0.2, 0.5)), table((0.8, 0.9)), "REVERSED"), ("both nothing", zero, zero, "GONE"),
        ("go-flows partly, nProbe nothing", table((0.3, 0.9)), zero, "WEAKER"), ("one seed fails", table(((0.9, 1.0), (0.05, 0.2), (0.9, 1.0))), zero, "UNCLEAR"), ("broken detector", full, table((0.0, 0.0), recall=0.6), "NOT READABLE"), ("recall lost", table((0.9, 0.99), loss=0.05), zero, "NOT READABLE"), ("false alarms", table((0.9, 0.99), fa=0.03), zero, "NOT READABLE"),
        ("AI reviewer 2: gate fails only at 0.5", full, table((0.0, 0.0), half_loss=0.05), "NOT READABLE"), ("AI reviewer 3: broken listening control", full, table((0.0, 0.01), p2_loss=0.1), "NOT READABLE"),
        ("AI reviewer 5: go-flows below its own controls", table((0.0, 0.0), base=0.2), zero, "UNCLEAR"), ("AI reviewer 5: nProbe below its own controls", zero, table((0.0, 0.0), base=0.15), "UNCLEAR"),
        ("no room for packet 1 only", full, table((0.95, 0.95), noise=(0.95, 0.95), noise2=(0.0, 0.0)), "NOT READABLE"), ("nProbe accepts fewer than its controls", full, table((0.0, 0.0), base=0.15), "UNCLEAR")]:
    got = w(g, p); assert got == want, (name, got, want); n += 1
print("ALL PASS:", n, "worlds")
