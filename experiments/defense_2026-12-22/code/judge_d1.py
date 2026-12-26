"""D1 pilot judge: applies the Decision section of PREREG_D1_PILOT.md literally to a blind_check.py output file.
usage: [ALLOW_SMOKE=1] judge_d1.py OUT.jsonl"""
import json, os, sys

MAIN_ARMS = ("blind", "all", "random", "match", "undefended", "twin", "none")
CLEAN_ARMS = ("blind", "all", "match", "twin")
RULES = ("strict", "cut")
PLANNED = 3


def fmt(v):
    return "-" if v is None else (f"{v:.3f}" if isinstance(v, float) else str(v))


def verdict_of(info):
    """info: (informative, fail) per seed in run order. STOP as soon as two informative seeds fail."""
    inf = inf_fail = 0
    for informative, fail in info:
        if informative:
            inf += 1; inf_fail += int(fail)
        if inf_fail >= 2: return "STOP"
    if len(info) < PLANNED: return "INCOMPLETE"
    return "UNINFORMATIVE" if inf < 2 else "CONTINUE"


def judge(rows, allow_smoke=False):
    configs = {r["config"] for r in rows}
    if len(configs) != 1: raise ValueError(f"rows carry {len(configs)} configs")
    if "smoke1" in configs.pop() and not allow_smoke: raise ValueError("smoke1 rows refused; set ALLOW_SMOKE=1 to judge them")
    arms, done, order = {}, set(), []
    for r in rows:
        s = r["seed"]
        if s not in order: order.append(s)
        if r["kind"] == "seed-done":
            if s in done: raise ValueError(f"duplicate seed-done for seed {s}")
            done.add(s); continue
        key = (s, r["condition"], r["arm"], r["rule"])
        if key in arms: raise ValueError(f"duplicate row {key}")
        arms[key] = r
    info, lines, meets_all, meets_match, blind_pass = [], [], [], [], []
    for s in order:
        if s not in done: raise ValueError(f"seed {s} has no seed-done row")
        for cond, al in (("MAIN", MAIN_ARMS), ("CLEAN", CLEAN_ARMS)):
            for a in al:
                for r in RULES:
                    if (s, cond, a, r) not in arms: raise ValueError(f"missing row {(s, cond, a, r)}")
        g = lambda c, a, r: arms[(s, c, a, r)]
        und = [g("MAIN", "undefended", r)["added"] for r in RULES]
        informative = all(x >= 0.50 for x in und)
        benign = {a: max(g("MAIN", a, r)["benign_dropped_share"] for r in RULES) for a in ("blind", "all", "random", "match")}
        benign["clean"] = max(g("CLEAN", "blind", r)["benign_dropped_share"] for r in RULES)
        fail = (any(g("MAIN", "blind", r)["added"] > 0.02 or not g("MAIN", "blind", r)["gate"] for r in RULES)
                or any(not g("CLEAN", "blind", r)["gate"] for r in RULES)
                or benign["blind"] > 0.05 or benign["clean"] > 0.05)
        info.append((informative, fail)); blind_pass.append(informative and not fail)

        def meets(a):
            return (benign[a] <= 0.05 and all(g("MAIN", a, r)["added"] <= 0.02 and g("MAIN", a, r)["gate"] for r in RULES)
                    and all(g("CLEAN", a, r)["gate"] and g("CLEAN", a, r)["benign_dropped_share"] <= 0.05 for r in RULES if a in CLEAN_ARMS)) and informative
        meets_all.append(meets("all")); meets_match.append(meets("match"))
        lines.append(f"seed {s}: informative {'yes' if informative else 'no'}, fail {'yes' if fail else 'no'}, "
                     f"undefended added {und[0]:.3f} strict / {und[1]:.3f} cut")
        for cond, al in (("MAIN", MAIN_ARMS), ("CLEAN", CLEAN_ARMS)):
            for a in al:
                for r in RULES:
                    x = g(cond, a, r)
                    lines.append(f"  {cond:5s} {a:10s} {r:6s} added {fmt(x['added'])} gate {fmt(x['gate'])} "
                                 f"recall {fmt(x['recall'])} benign_drop {fmt(x['benign_dropped_share'])}")
    v = verdict_of(info)
    lines.append(f"seeds run {len(order)} of {PLANNED}; informative {sum(i for i, _ in info)}; failing informative "
                 f"{sum(1 for i, f in info if i and f)}")
    lines.append(f"side: all arm meets the limits in {sum(meets_all)} informative seeds -> "
                 + ("hiding the reached fields is not needed: that claim is dropped" if sum(meets_all) >= 2 else "claim kept"))
    lines.append(f"side: match arm meets the limits in {sum(meets_match)} informative seeds -> "
                 + ("match becomes the method" if sum(meets_match) >= 2 else "match is not the method"))
    lines.append(f"wording: removes the measured backdoor inside the health gate in {sum(blind_pass)} of {len(order)} development seeds run" if v == "CONTINUE" else
                 f"wording: does not remove the measured backdoor inside the health gate in enough seeds ({sum(blind_pass)} of {len(order)} run)" if v == "STOP" else "wording: no conclusion")
    lines.append(f"VERDICT {v}")
    return v, lines


def main():
    rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
    _, lines = judge(rows, allow_smoke=os.environ.get("ALLOW_SMOKE") == "1")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
