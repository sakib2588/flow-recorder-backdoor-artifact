import json, pathlib, shutil, sys, tempfile; sys.path.insert(0, str(pathlib.Path(__file__).parent)); import judge_genis as j
U = pathlib.Path(__file__).resolve().parent.parent / "unsw"
def world(change=lambda c, r, d: None):
    g = pathlib.Path(tempfile.mkdtemp())
    for c in j.CAP:
        (g / c).mkdir()
        for r in (*j.REC, "nprobe_wide", "edits"): d = json.load(open(U / f"{r}.json")); change(c, r, d); json.dump(d, open(g / c / f"{r}.json", "w"))
    return g
def verdict(f): g = world(f); o = j.judge(U, g); shutil.rmtree(g); return " ".join(x for x in o if x.startswith("VERDICT")), o
def t(name, f, *want):
    v, o = verdict(f); assert all(w in v for w in want), (name, v); print("ok", name)
t("same data gives YES", lambda c, r, d: None, "captures: YES", "2a, nProbe leaves packet 1 out of its TTL fields: YES", "2b, a further flag on packet 2 moves the latency: YES", "2c, other edits of packet 2 move no latency: YES")
def a(c, r, d):
    if c == "dos-hulk" and r == "nprobe": d["ttl@1"][0] = 3368
t("a main cell turns", a, "captures: NO")
def b(c, r, d):
    if c == "dos-hulk" and r == "argus":
        for e in ("ttl@last", "ttl@all", "window@last", "window@all", "dscp@all"): d[e][0] = 0
t("five side cells turn in one capture", b, "captures: PARTLY")
def b2(c, r, d):
    if c == "dos-hulk" and r == "argus":
        for e in ("ttl@last", "ttl@all", "window@last", "window@all", "dscp@all"): d[e][0] = d[e][1] // 2
t("five side cells weaken in one capture", b2, "captures: PARTLY")
def b3(c, r, d):
    if r == "argus": d["dscp@all"][0] = 0
t("one side cell turns everywhere", b3, "captures: PARTLY")
def b4(c, r, d):
    if r == "argus" and c == "dos-hulk": d["dscp@all"][0] = d["dscp@all"][1] // 2
t("one side cell weakens once", b4, "captures: YES")
def b5(c, r, d):
    if r == "argus": d["no edit, recorded again"] = 400
t("one recorder is noisy everywhere", b5, "captures: NOT JUDGED", "2a, nProbe leaves packet 1 out of its TTL fields: NOT JUDGED")
def b6(c, r, d):
    if r == "edits": d["edited"]["push flag@2"] = 0
try: verdict(b6); raise SystemExit("an edit without flows was not noticed")
except AssertionError: print("ok an edit without flows stops the judge")
def e(c, r, d):
    if r == "nprobe_wide" and c == "dos-hulk": d["ttl@1"] = {"MIN_TTL": 3000}
t("packet 1 reaches a field in one capture", e, "2a, nProbe leaves packet 1 out of its TTL fields: NO (3 of 4")
def h(c, r, d):
    if r == "nprobe_wide": d["cwr flag@2"].pop("CLIENT_NW_LATENCY_MS")
t("no latency move", h, "2b, a further flag on packet 2 moves the latency: NO (0 of 4")
def k(c, r, d):
    if r == "edits" and c in ("dos-hulk", "dos-slowloris"): d["flows"] = 100
t("too few flows", k, "captures: NOT JUDGED", "2b, a further flag on packet 2 moves the latency: NOT JUDGED")
def m(c, r, d):
    if r == "goflows" and c == "dos-hulk": d["no edit, recorded again"] = 400; d["ttl@1"][0] = 0
t("a noisy recorder is left out", m, "captures: YES")
print("all pass")
