"""Compare frozen predictions with recorded counts, by the rules of RULES_PREDICT.md, Section 7. Reads only small JSON files.

usage: judge.py UNSW_DIR OUT.json PRED.json:REC_DIR [PRED.json:REC_DIR ...]

PRED.json is the frozen output of predict.py for one slice. REC_DIR holds the battery's outputs for the same slice
(goflows.json, nprobe.json, nfstream.json, argus.json, each {edit: [changed records, edited flows], "no edit, recorded again": n},
and edits.json with "flows"; nprobe_wide.json is read for the TTL counters if it is there). UNSW_DIR holds the same four files
for the UNSW-NB15 slice, for the baseline "copy the UNSW-NB15 map". All limits are compared as exact fractions."""
import sys, json, os
NAMES = ["goflows", "nprobe", "nfstream", "argus"]
def word(ch, n): return "NO" if n <= 0 or 20 * ch <= n else "REACHES" if 10 * ch >= 9 * n else "PARTLY"
def near(a, b, n): return 50 * abs(a - b) <= n                  # within 2 percent of the edited flows; a may be a fraction of n (baseline 1)

def slice_result(pred, rec_dir, unsw):
    P = json.load(open(pred)); rec = {n: json.load(open(os.path.join(rec_dir, n + ".json"))) for n in NAMES}; e = os.path.join(rec_dir, "edits.json")
    flows = json.load(open(e))["flows"] if os.path.exists(e) else P["battery flows"]; res = {"slice": P["capture"], "battery flows, recording run": flows, "battery flows, script": P["battery flows"], "cells": [], "faults": []}
    if flows != P["battery flows"]: res["faults"].append(f"the script found {P['battery flows']} battery flows, the recording run {flows}")
    res["judged"] = flows >= 300; noisy = [n for n in NAMES if rec[n].get("no edit, recorded again", 0) != 0]; res["recorders that differ from themselves"] = noisy
    for c, x in P["cells"].items():
        name, ed = c.split("|"); ch, n = rec[name][ed]; u_ch, u_n = unsw[name][ed]; held = x["records that hold an edited flow"]
        if n != x["edited flows"]: res["faults"].append(f"{c}: the script counted {x['edited flows']} edited flows, the recording run {n}")
        j = res["judged"] and n >= 100 and name not in noisy; only = x["count only"]; pc = x["changed"]; b2 = x["baseline field list"]
        okc = near(pc, ch, n); okw = okc if only else word(pc, n) == word(ch, n)
        b1c = 50 * abs(u_ch * n - ch * u_n) <= n * u_n if u_n else near(0, ch, n); b1w = b1c if only else (word(u_ch, u_n) == word(ch, n))
        b2c = near(b2, ch, n); b2w = b2c if only else word(b2, n) == word(ch, n)
        res["cells"].append({"cell": c, "group": x["group"], "judged": j, "count only": only, "predicted": pc, "recorded": ch, "edited flows": n, "predicted word": word(pc, n), "recorded word": word(ch, n), "right word": okw, "right count": okc,
                             "per record: predicted word": word(pc, held), "per record: recorded word": word(ch, held), "records of the model that hold an edited flow": held,
                             "baseline unsw: word": word(u_ch, u_n), "baseline unsw: right word": b1w, "baseline unsw: right count": b1c, "baseline field list: count": b2, "baseline field list: right word": b2w, "baseline field list: right count": b2c,
                             "decided by our time settings": x["decided by our time settings"]})
    def tally(sel):
        v = [k for k in res["cells"] if k["judged"] and sel(k)]; t = lambda f: sum(1 for k in v if k[f])
        return {"judged cells": len(v), "right words": t("right word"), "right counts": t("right count"), "right words per record": sum(1 for k in v if (k["right count"] if k["count only"] else k["per record: predicted word"] == k["per record: recorded word"])),
                "baseline unsw right words": t("baseline unsw: right word"), "baseline unsw right counts": t("baseline unsw: right count"), "baseline field list right words": t("baseline field list: right word"), "baseline field list right counts": t("baseline field list: right count"),
                "judged cells decided by our time settings": t("decided by our time settings"), "of them right words": sum(1 for k in v if k["decided by our time settings"] and k["right word"])}
    res["group C"] = tally(lambda k: k["group"] == "C"); res["all 84"] = tally(lambda k: True); res["group A"] = tally(lambda k: k["group"] == "A"); res["group B"] = tally(lambda k: k["group"] == "B"); g = res["group C"]; m = g["judged cells"]
    res["word bar"] = m > 0 and 100 * g["right words"] >= 95 * m; res["count bar"] = m > 0 and 100 * g["right counts"] >= 90 * m
    res["beats both baselines"] = g["right words"] > max(g["baseline unsw right words"], g["baseline field list right words"]); res["a baseline is as good"] = not res["beats both baselines"]
    w = os.path.join(rec_dir, "nprobe_wide.json")
    if os.path.exists(w):
        W = json.load(open(w)); res["ttl counters"] = {}
        for c, x in P["cells"].items():
            if "wide template, records with a changed ttl counter" in x:
                ed = c.split("|")[1]; got = max([v for f, v in W.get(ed, {}).items() if f.startswith("NUM_PKTS_TTL")], default=0) if isinstance(W.get(ed), dict) else None
                res["ttl counters"][ed] = {"predicted": x["wide template, records with a changed ttl counter"], "recorded (largest count over the counter fields)": got}
    return res

def verdict(S):
    """Section 7 of the rules. The words are tried in this order and the first that fits is the verdict."""
    J = [s for s in S if s["judged"]]; n = len(J)
    if n < 3: return "NOT JUDGED"
    if sum(1 for s in J if s["a baseline is as good"]) >= 3: return "NOT INFORMATIVE"
    both = sum(1 for s in J if s["word bar"] and s["count bar"]); w = sum(1 for s in J if s["word bar"])
    if both == n: return "PREDICTED" if sum(1 for s in J if s["beats both baselines"]) >= 3 else "NOT INFORMATIVE"   # all bars hold: the word turns on the baselines alone
    if w == n or both == n - 1: return "PREDICTED IN PART"          # here both < n: the count bar holds in fewer slices than the word bar, or one slice misses a bar
    return "NOT PREDICTED"

if __name__ == "__main__":
    unsw = {n: json.load(open(os.path.join(sys.argv[1], n + ".json"))) for n in NAMES}; S = [slice_result(*a.split(":", 1), unsw) for a in sys.argv[3:]]
    for s in S:
        print(f"== {s['slice']}: {s['battery flows, recording run']} battery flows, {'judged' if s['judged'] else 'NOT judged (under 300 battery flows)'}", "| recorders not judged:", s["recorders that differ from themselves"] or "none")
        for f in s["faults"][:10]: print("   FAULT", f)
        for g in ("group C", "group A", "group B", "all 84"):
            t = s[g]; print(f"   {g:8s} judged cells {t['judged cells']:2d} | right words {t['right words']:2d} right counts {t['right counts']:2d} | per record right words {t['right words per record']:2d} | baseline UNSW-NB15 map {t['baseline unsw right words']:2d} and {t['baseline unsw right counts']:2d} | baseline field list {t['baseline field list right words']:2d} and {t['baseline field list right counts']:2d} | decided by our time settings {t['judged cells decided by our time settings']} (right words {t['of them right words']})")
        print("   word bar (95 percent of group C):", s["word bar"], "| count bar (90 percent):", s["count bar"], "| more right group C words than both baselines:", s["beats both baselines"])
        for k in s["cells"]:
            if not (k["right word"] and k["right count"]): print("   MISS %-26s %s %-10s predicted %6d %-7s recorded %6d %-7s of %6d edited flows%s" % (k["cell"], k["group"], "" if k["judged"] else "not judged", k["predicted"], k["predicted word"], k["recorded"], k["recorded word"], k["edited flows"], " (count only)" if k["count only"] else ""))
        for ed, t in s.get("ttl counters", {}).items(): print("   TTL counters of the wide template, %-9s predicted %6d recorded %s" % (ed, t["predicted"], t["recorded (largest count over the counter fields)"]))
    v = verdict(S); print("VERDICT:", v); json.dump({"verdict": v, "slices": S}, open(sys.argv[2], "w"), indent=1)
