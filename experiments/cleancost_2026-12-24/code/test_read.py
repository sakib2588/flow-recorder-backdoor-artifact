import read_verdict as R
g = lambda a, b, c: dict(zip(R.LINES, (a, b, c)))
assert R.word([g(0, 0, 0), g(.02, .02, .02), g(-1, 0, 0)]) == "FREE"
assert R.word([g(.03, 0, 0), g(.03, 0, 0), g(.03, 0, 0)]) == "COSTLY"
assert R.word([g(.03, 0, 0), g(0, .03, 0), g(0, 0, .03)]) == "MIXED"
assert R.word([g(0, 0, .03), g(0, 0, .03), g(0, 0, .01)]) == "MIXED"
m = lambda c, a, f: {"1pc": {"recall_carriers": c, "recall_all": a, "fa": f}}
d = {s: {"undefended": m(1, 1, .01), "second": m(1, 1, .01), "random": m(1, 1, .01)} for s in (1, 2, 3)}
assert R.bad_lines(d, "1pc") == []; d[2]["random"] = m(1, .9, .01); assert R.bad_lines(d, "1pc") == ["loss_all"]
print("tests pass")
