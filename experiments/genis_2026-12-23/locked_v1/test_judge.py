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
t("same data gives YES", lambda c, r, d: None, "GeNIS: YES", "2a, nProbe leaves packet 1 out of its TTL fields: YES", "2b, a further flag on packet 2 moves the latency: YES", "2c, other edits of packet 2 move no latency: YES")
def a(c, r, d):
    if c == "dos-hulk" and r == "nprobe": d["ttl@1"][0] = 3368
t("a main cell turns", a, "GeNIS: NO")
def b(c, r, d):
    if c == "dos-hulk" and r == "argus":
        for e in ("ttl@last", "ttl@all", "window@last", "window@all", "dscp@all"): d[e][0] = 0
t("five side cells turn in one capture", b, "GeNIS: PARTLY")
def e(c, r, d):
    if r == "nprobe_wide" and c == "dos-hulk": d["ttl@1"] = {"MIN_TTL": 3000}
t("packet 1 reaches a field in one capture", e, "2a, nProbe leaves packet 1 out of its TTL fields: NO (3 of 4")
def h(c, r, d):
    if r == "nprobe_wide": d["cwr flag@2"].pop("CLIENT_NW_LATENCY_MS")
t("no latency move", h, "2b, a further flag on packet 2 moves the latency: NO (0 of 4")
def k(c, r, d):
    if r == "edits" and c in ("dos-hulk", "dos-slowloris"): d["flows"] = 100
t("too few flows", k, "GeNIS: NOT JUDGED")
def m(c, r, d):
    if r == "goflows" and c == "dos-hulk": d["no edit, recorded again"] = 400; d["ttl@1"][0] = 0
t("a noisy recorder is left out", m, "GeNIS: YES")
print("all pass")
