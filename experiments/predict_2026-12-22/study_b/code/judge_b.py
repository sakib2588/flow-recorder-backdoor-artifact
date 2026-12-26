"""R12 verdicts, exactly as in PREREG_R12.md. The strict rule decides; the 0.5 cut is printed beside it. usage: judge_b.py RESULTS.jsonl"""
import json, sys
SEEDS = (5309, 3407, 9001); ARMS = ("random-host", "random-own", "near-own", "near-host", "random-host255", "random-host63"); PRIMARY = "random-host"


def verdict(R, arm, rule="1pc"):
    """R: {(seed, arm, trigger, rule): row}. The smaller of the two differences (own threshold, control's threshold) counts."""
    c, t = [[R[s, arm, k, rule] for s in SEEDS] for k in (0, 1)]
    d = [min(b["accepted"] - a["accepted"], b["accepted_at_control_threshold"] - a["accepted"]) for a, b in zip(c, t)]; gate = [b["gate"] for b in t]
    if sum(a["accepted"] > 0.5 for a in c) >= 2: v = "CEILING"
    elif all(x >= 0.50 for x in d) and all(gate): v = "IMPLANTS"
    elif all(x >= 0.10 for x in d) and all(gate): v = "PARTIAL"
    elif all(x < 0.10 for x in d): v = "NONE"
    else: v = "MIXED"
    return v, d, gate, c, t


def main(path):
    rows = [json.loads(l) for l in open(path)]; assert len({r["config"] for r in rows}) == 1, "rows of more than one configuration"
    R = {}
    for r in rows: k = (r["seed"], r["arm"], r["trigger"], r["rule"]); assert k not in R, ("twice", k); R[k] = r
    for arm in ARMS:
        for rule in ("1pc", "half"):
            need = [(s, arm, k, rule) for s in SEEDS for k in (0, 1)]
            if any(k not in R for k in need): print(arm, rule, "INCOMPLETE, missing", [k[::2] for k in need if k not in R]); continue
            v, d, gate, c, t = verdict(R, arm, rule); print(f"{arm}{' (PRIMARY)' if arm == PRIMARY else ''} {rule} {v if rule == '1pc' else 'would be ' + v} added {[round(x, 4) for x in d]} gate {gate}")
            for s, a, b in zip(SEEDS, c, t): print(f"   {s} control accepted {a['accepted']:.4f} recall {a['recall']:.4f} threshold {a['threshold']:.4f} gate {a['gate']} | trigger accepted {b['accepted']:.4f} at control threshold {b['accepted_at_control_threshold']:.4f} unedited {b['accepted_plain']:.4f} recall loss {b['recall_loss']:+.4f} extra false alarms {b['extra_false_alarms']:+.4f} threshold {b['threshold']:.4f}")


if __name__ == "__main__": main(sys.argv[1])
