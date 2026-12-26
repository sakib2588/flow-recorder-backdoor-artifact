import copy, judge as J
def mk(ty, p1, p2, pl=0., noise=0., fa=0., loss=0., rec=1.):
    q = {}
    for s in J.SEEDS:
        for k in ("twin", "none", "typed", "p1"):
            a = dict(typed=ty, p1=p1, p2=p2, plain=pl) if k in ("typed", "p1") else dict.fromkeys(("typed", "p1", "p2", "plain"), noise); r = dict(accepted_all={v: x * 1000 for v, x in a.items()}, of_all=1000, extra_false_alarms=fa, recall_loss=loss, recall=rec); q[s, k] = dict(rules={"half": r, "1pc": r})
    return q
last = lambda q, fx, rec: J.judge(q, fx, rec)[-1].split(": ")[1]; F = (5000, 2000, .10, .95)
assert last(mk(1, .08, .95), F, "nprobe") == "SAME GAP; packet 2 WORKS"
assert last(mk(1, .13, .95), F, "nprobe").startswith("PARTLY") and last(mk(.95, .5, .2), F, "nprobe") == "NO GAP; packet 2 DOES NOT REACH THE CRITERION"
assert last(mk(.85, .05, .9), F, "nprobe").startswith("PARTLY") and last(mk(.4, 0, 0), F, "nprobe").startswith("NOT READABLE")
assert last(mk(1, 0, 1, fa=.03), F, "nprobe").startswith("NOT READABLE") and last(mk(1, 0, 1), (5000, 400, .1, .9), "nprobe").startswith("NOT READABLE") and last(mk(1, 0, 1, rec=.6), F, "nprobe").startswith("NOT READABLE")
assert last(mk(1, .97, 1), F, "goflows") == "AS SAID" and last(mk(1, .9, 1), F, "goflows") == "NOT AS SAID" and last(mk(1, 1, 1, noise=.6), F, "goflows") == "NOT AS SAID"
q = mk(1, .08, .95); q[J.SEEDS[2], "typed"]["rules"]["half"]["accepted_all"]["p1"] = 700; assert last(q, F, "nprobe").startswith("NO GAP")
print("judge tests passed")
