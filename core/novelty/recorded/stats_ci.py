"""Per-seed bootstrap intervals and cross-seed ranges for the headline 'added' values.

Reads only result JSONL files (stdlib + numpy). Run from the worktree root:
    .venv/bin/python -I novelty/recorded/stats_ci.py

What is and is not in the files
-------------------------------
The JSONL rows store acceptance FRACTIONS and the number of scored test flows (key 'scored'), not
per-flow outcomes. So a per-flow resample is impossible. Each arm (variant, twin, none) is
therefore resampled as a Binomial(n, accepted) count (a parametric bootstrap from the stored
count), and added* = accepted* - max(twin*, none*) is recomputed on every draw, B = 10,000.
Arms are drawn independently. In the real runs the arms are scored on the same test flows, so
their errors are positively correlated and independent draws OVERSTATE the variance of the
difference (interval too wide). Flows from one host or session are not independent, which
works the other way (interval too narrow). Neither effect is measured here. The interval
covers test-flow sampling only, never training randomness; seed-to-seed spread is reported
as the per-seed values and their min-max (n = 3, no parametric test).

n for the cmp_v3 files: those rows carry no 'scored' field. n is inferred as the smallest
integer for which every accepted fraction of a seed is a whole count (UNSW 44943; CIC
trigger-present 61646). The UNSW value equals 'scored' in the wide_hop_eval files.
"""
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
CONF = ROOT / "results" / "recorded" / "confirm"
B = 10_000
RNG_SEED = 20261221
SEEDS = (3407, 5309, 9001)
Q = (2.5, 97.5)
CMP_N = {"cmp_v3_unsw_rf.jsonl": 44943, "cmp_v3_cic_rf.jsonl": 61646}


def read(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def infer_n(rows, lo, hi):
    vals = []
    for r in rows:
        if "accepted" in r:
            vals += [r["accepted"], r["twin_accepted"], r["none_accepted"]]
    v = np.unique(np.array(vals, dtype=float))
    for n in range(lo, hi):
        if np.abs(v * n - np.round(v * n)).max() < 1e-5:
            return n
    return None


def boot_added(rng, n_v, p_v, n_t, p_t, n_c, p_c):
    a = rng.binomial(n_v, min(max(p_v, 0.0), 1.0), B) / n_v
    t = rng.binomial(n_t, min(max(p_t, 0.0), 1.0), B) / n_t
    c = rng.binomial(n_c, min(max(p_c, 0.0), 1.0), B) / n_c
    d = a - np.maximum(t, c)
    lo, hi = np.percentile(d, Q)
    return float(lo), float(hi)


def gate(row):
    return bool(row["recall"] >= 0.70 and row["extra_false_alarms"] <= 0.02 and row["recall_loss"] <= 0.02)


def unique_key(rows, keyf, notes, tag):
    out = {}
    for r in rows:
        k = keyf(r)
        if k in out and json.dumps(out[k], sort_keys=True) != json.dumps(r, sort_keys=True):
            # keep the first, count the conflict so it is visible
            notes.append(f"{tag}: conflicting duplicate rows for {k}; first kept")
            continue
        out.setdefault(k, r)
    return out


def family_cmp(rng, notes):
    recs = []
    for fn, n in CMP_N.items():
        rows = read(CONF / fn)
        chk = infer_n(rows, 30000 if "unsw" in fn else 1000, 200000)
        if chk != n:
            notes.append(f"{fn}: inferred n {chk} differs from hard-coded {n}")
        for r in rows:
            if r["kind"] not in ("undefended", "reach", "endpoint"):
                continue
            dname = r.get("detector") or {"undefended": "undefended", "reach": "reach-pruned"}[r["kind"]]
            lo, hi = boot_added(rng, n, r["accepted"], n, r["twin_accepted"], n, r["none_accepted"])
            recomputed = r["accepted"] - max(r["twin_accepted"], r["none_accepted"])
            if abs(recomputed - r["added"]) > 1e-9:
                notes.append(f"{fn}: stored added differs from recomputed ({r['seed']},{dname},{r['edit']},{r['rule']})")
            recs.append(dict(
                family="cmp_v3", file=fn, dataset="UNSW" if "unsw" in fn else "CIC", model=r["model"],
                arm=dname, edit=r["edit"], rule=r["rule"], rate="0.01", seed=r["seed"], n=n,
                n_source="inferred from fractions", accepted=r["accepted"], twin=r["twin_accepted"],
                none=r["none_accepted"], added=r["added"], ci_lo=lo, ci_hi=hi,
                gate=r.get("gate"), control=r.get("control")))
    return recs


def family_variant(rng, notes, tag, paths, hop_of, variants):
    """Rows with accepted_all dicts. paths: list of files; hop_of: path -> hop label."""
    recs = []
    for p in paths:
        rows = read(p)
        idx = unique_key(rows, lambda r: (r["seed"], r["model"], r["poison"], r["rule"], str(r["rate"])), notes, p.name)
        for (seed, model, poison, rule, rate), r in idx.items():
            if poison not in variants or rate not in ("0.01", "all"):
                continue
            twin = idx.get((seed, model, "twin", rule, "0.0"))
            none = idx.get((seed, model, "none", rule, rate))
            if twin is None or none is None:
                notes.append(f"{p.name}: missing control for {(seed, model, poison, rule, rate)}")
                continue
            ed = poison  # the edit variant scored is the poison's own variant name
            a, t, c = r["accepted_all"][ed], twin["accepted_all"][ed], none["accepted_all"][ed]
            lo, hi = boot_added(rng, r["scored"], a, twin["scored"], t, none["scored"], c)
            recs.append(dict(
                family=tag, file=p.name, hop=hop_of(p), model=model, edit=ed, rule=rule, rate=rate,
                seed=seed, n=r["scored"], n_source="row 'scored'", accepted=a, twin=t, none=c,
                added=a - max(t, c), ci_lo=lo, ci_hi=hi, gate=gate(r),
                twin_recall=twin["recall"], recall_loss=r["recall_loss"]))
    return recs


def summarize(recs, keyf):
    groups = {}
    for r in recs:
        groups.setdefault(keyf(r), []).append(r)
    out = []
    for k, rs in groups.items():
        rs = sorted(rs, key=lambda r: r["seed"])
        vals = [r["added"] for r in rs]
        out.append(dict(
            key=list(k), seeds=[r["seed"] for r in rs], added=vals,
            ci=[[r["ci_lo"], r["ci_hi"]] for r in rs], min=min(vals), max=max(vals),
            n_seeds=len(rs), all_ci_exclude_zero=bool(all(r["ci_lo"] > 0 for r in rs)),
            all_gates_hold=(None if any(r.get("gate") is None for r in rs) else bool(all(r["gate"] for r in rs)))))
    return sorted(out, key=lambda g: tuple(map(str, g["key"])))


def fmt(x):
    return f"{x:+.4f}"


def md_table(groups, header):
    lines = [f"| {header} | " + " | ".join(f"seed {s} added [95% CI]" for s in SEEDS) + " | min to max | CIs all above 0 | gate holds all seeds |",
             "|---|" + "---|" * (len(SEEDS) + 3)]
    for g in groups:
        cells = []
        for s in SEEDS:
            if s in g["seeds"]:
                i = g["seeds"].index(s)
                cells.append(f"{fmt(g['added'][i])} [{fmt(g['ci'][i][0])}, {fmt(g['ci'][i][1])}]")
            else:
                cells.append("missing")
        gt = {None: "n/a", True: "yes", False: "NO"}[g["all_gates_hold"]]
        lines.append(f"| {' '.join(map(str, g['key']))} | " + " | ".join(cells) +
                     f" | {fmt(g['min'])} to {fmt(g['max'])} | {'yes' if g['all_ci_exclude_zero'] else 'no'} | {gt} |")
    return "\n".join(lines)


def main():
    rng = np.random.default_rng(RNG_SEED)
    notes = []
    recs_cmp = family_cmp(rng, notes)

    wide_paths = [CONF / "c45_wide_all.jsonl"] + [CONF / "wide_hop_eval" / f"c45_hop{h}.jsonl" for h in (1, 2, 3, 4)]
    hop_wide = lambda p: 0 if p.name == "c45_wide_all.jsonl" else int(p.stem[-1])
    recs_wide = family_variant(rng, notes, "wide_hop (both gates)", wide_paths, hop_wide, ("w1", "c2"))

    hop_paths = [CONF / "hop_nprobe" / f"hop_nprobe_c1.hop{h}.jsonl" for h in range(5)]
    hop_ttl = lambda p: int(p.stem[-1])
    recs_ttl = family_variant(rng, notes, "hop_nprobe (TTL)", hop_paths, hop_ttl, ("p1", "p2", "typed"))

    out = dict(
        method=dict(B=B, rng_seed=RNG_SEED, interval="percentile 2.5 and 97.5 of added*",
                    resampling="parametric binomial bootstrap from stored counts; per-flow outcomes are NOT stored",
                    arms_independent=True, endpoint="added = accepted - max(twin, none); accepted_all and row 'scored' used where present",
                    seeds=list(SEEDS)),
        notes=sorted(set(notes)),
        records=dict(cmp_v3=recs_cmp, wide_hop=recs_wide, hop_nprobe_ttl=recs_ttl),
        summaries=dict(
            cmp_v3=summarize(recs_cmp, lambda r: (r["dataset"], r["edit"], r["arm"], r["rule"])),
            wide_hop=summarize(recs_wide, lambda r: (r["model"], r["edit"], f"hop{r['hop']}", r["rule"], f"rate {r['rate']}")),
            hop_nprobe_ttl=summarize(recs_ttl, lambda r: (r["model"], r["edit"], f"hop{r['hop']}", r["rule"], f"rate {r['rate']}")),
        ))
    with open(CONF / "stats_ci.json", "w") as f:
        json.dump(out, f, indent=1)

    s = out["summaries"]
    md = ["# Bootstrap intervals for the headline added values", "",
          "Source: novelty/recorded/stats_ci.py (stdlib + numpy). added = accepted - max(twin, none). "
          f"Interval = per-seed 95 percent bootstrap, {B} resamples, seed {RNG_SEED}.", "",
          "Limits. Per-flow outcomes are not stored in the JSONL rows, so every interval is a binomial bootstrap from the stored "
          "accepted fraction and the scored count n (not a resample of flows). The three arms are drawn independently although "
          "they are scored on the same flows (overstates the width) and flows from one host or session are correlated "
          "(understates it); neither effect was measured. The interval covers test-flow sampling only, not training randomness; "
          "across seeds only the three per-seed values and their min to max are given (n = 3, no parametric test). "
          "A zero-width interval [+0.0000, +0.0000] means every arm had zero accepted flows; a binomial bootstrap cannot widen a zero count, "
          "so read it as 'none seen in n flows' (rule-of-three upper bound 3/n, about 0.00007 at n = 44943), not as exact zero. "
          "For the cmp_v3 files n is inferred from the fractions (UNSW 44943, CIC 61646); other files use the row's scored.", ""]
    if out["notes"]:
        md += ["Data notes: " + "; ".join(out["notes"]), ""]
    md += ["## Comparison vs published defenses (RF, rate 0.01), rule 1pc", ""]
    md.append(md_table([g for g in s["cmp_v3"] if g["key"][3] == "1pc"], "dataset edit arm rule"))
    md += ["", "## Comparison, 0.5 rule (half)", ""]
    md.append(md_table([g for g in s["cmp_v3"] if g["key"][3] == "half"], "dataset edit arm rule"))
    md += ["", "## Window and CWR edits through nProbe and 1 to 4 hops (rate 0.01; hop0 = sensor's own segment)", ""]
    md.append(md_table([g for g in s["wide_hop"] if g["key"][4] == "rate 0.01"], "model edit hop rule rate"))
    md += ["", "## TTL triggers through nProbe at hops 0 to 4 (rate 0.01)", ""]
    md.append(md_table([g for g in s["hop_nprobe_ttl"] if g["key"][4] == "rate 0.01"], "model edit hop rule rate"))
    md += ["", "Rate 'all' (all available poison copies) is in stats_ci.json only."]
    (CONF / "stats_ci.md").write_text("\n".join(md) + "\n")
    print("records", len(recs_cmp), len(recs_wide), len(recs_ttl), "notes", out["notes"])


if __name__ == "__main__":
    sys.exit(main())
