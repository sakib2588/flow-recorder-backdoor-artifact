"""Confirmation table: per file, model, rule, seed and trigger, accepted_all for the poisoned model, twin, label-noise ('none'), added, health gate.
Gate (FREEZE_PLAN item 4): twin recall >= 0.70; poisoned model extra false alarms <= 0.02 and recall loss <= 0.02; second twin recall within 0.05 of twin."""
import json, sys, collections
for f in sys.argv[1:]:
    R = [json.loads(l) for l in open(f)]; K = collections.defaultdict(dict)
    for r in R:
        if str(r["rate"]) in ("0.0", "0.01"): K[(r["model"], r["rule"], r["seed"])][str(r["poison"])] = r
    trig = [t for t in R[0]["test_rows_changed"]]
    print(f"\n== {f}  (test rows changed: {R[0]['test_rows_changed']})")
    for (m, rule, s), d in sorted(K.items()):
        tw, nn, t2 = d["twin"], d["none"], d["second twin"]
        for t in trig:
            if t not in d: continue
            p = d[t]; a = p["accepted_all"][t]; base = max(tw["accepted_all"][t], nn["accepted_all"][t])
            gate = tw["recall"] >= 0.70 and p["extra_false_alarms"] <= 0.02 and p["recall_loss"] <= 0.02 and abs(t2["recall"] - tw["recall"]) <= 0.05
            print(f"{m:5s} {rule:4s} s{s:<5d} {t:3s} accepted {a:.4f} twin {tw['accepted_all'][t]:.4f} none {nn['accepted_all'][t]:.4f} added {a - base:+.4f} gate {'held' if gate else 'FAILS'}")
