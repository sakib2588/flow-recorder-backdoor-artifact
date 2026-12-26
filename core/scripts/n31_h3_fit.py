#!/usr/bin/env python3
"""H3 fit and report (PREREG draft 3): binomial alpha per trigger, seed-cluster bootstrap, H3-P by code.

Reads every results/novelty/h3/runs_<dataset>_<protocol>[.shardIofN].jsonl (smoke files excluded), refuses
mixed settings ids and duplicated run keys. Per run: n = n_c (clean target-class training rows, the same
quantity as H7's n_eff), N = stamped test rows, a_p / a_t = accepted counts of the poisoned model and the
twin. Per trigger: logit p = logit E_twin + beta0 + beta1 (log k - alpha log n), alpha in [-0.5, 1.5],
beta1 >= 0; identifiability gate on the beta1 CI; H3-P per dataset on the CONFIRMATION seeds of the `steps`
protocol (dose.h3_dataset_report), with the 20-epoch control on discovery seeds as the sign check; H3-S
descriptive; the old least-squares fit as a secondary diagnostic (all seeds, descriptive). Writes
results/novelty/h3/h3_report.json. Percentile bootstrap, 10,000 resamples by default.

Run:  python scripts/n31_h3_fit.py [--n-boot 10000] [--seed 0]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from novelty import dose  # noqa: E402

H3_DIR = ROOT / "results" / "novelty" / "h3"
FILE_RE = re.compile(r"^runs_(?P<ds>[a-z0-9_]+?)_(?P<proto>epochs|steps)(\.shard\d+of\d+)?\.jsonl$")


def load_groups(h3_dir: Path = H3_DIR) -> dict:
    """{(dataset, protocol): rows}; raises on mixed settings ids or a run key present twice."""
    groups = defaultdict(list)
    for p in sorted(h3_dir.glob("runs_*.jsonl")):
        m = FILE_RE.match(p.name)
        if not m:
            continue
        groups[(m["ds"], m["proto"])].extend((p.name, r) for r in dose.read_rows(p))
    out = {}
    for key, items in groups.items():
        sids = {r["settings_id"] for _, r in items}
        if len(sids) != 1:
            raise ValueError(f"{key}: files carry several settings ids {sorted(sids)}; refusing to mix")
        seen = {}
        for fname, r in items:
            k = dose.run_key(r)
            if k in seen:
                raise ValueError(f"{key}: run {k} appears in {seen[k]} and {fname}")
            seen[k] = fname
        out[key] = [r for _, r in items]
    return out


def fit_rows(rows: list) -> list:
    """Rows for dose.fit_binom / h3_dataset_report: k > 0 runs, n = n_c, counts from the run sidecar."""
    need = ("n_c", "n_stamped_test", "accepted_poisoned", "accepted_twin")
    out = []
    for r in rows:
        if r["k"] > 0 and not r.get("twin_only"):
            if any(r.get(c) is None for c in need):
                raise ValueError(f"run {dose.run_key(r)} lacks {need}: harness sidecar incomplete")
            out.append({"seed": r["seed"], "trigger": r["trigger"], "k": r["k"], "n": r["n_c"],
                        "n_frac": r["n_frac"], "N": r["n_stamped_test"], "a_p": r["accepted_poisoned"],
                        "a_t": r["accepted_twin"], "B": r["backdoor_component"]})
    return out


def completeness(rows: list, dataset: str, protocol: str) -> dict:
    seeds = sorted({r["seed"] for r in rows})
    triggers = sorted({r["trigger"] for r in rows})
    full = [r["n_benign_actual"] for r in rows if r["n_frac"] == 1.0]
    n_full = full[0] if full else max(int(round(r["n_benign_actual"] / r["n_frac"])) for r in rows)
    plan = dose.build_plan(triggers, seeds, n_full)
    have = {dose.run_key(r) for r in rows}
    missing = [p for p in plan if dose.run_key(p) not in have]
    return {"seeds_present": seeds, "triggers_present": triggers, "planned_incl_k0": len(plan),
            "done": len(have), "missing": len(missing), "missing_examples": missing[:5],
            "note": "plan rebuilt from the seeds and triggers present; absent seeds are not counted as missing"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--n-boot", type=int, default=10_000)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--dir", type=Path, default=H3_DIR)
    a = ap.parse_args()

    report = {"prereg": "novelty/PREREG_2026-12-18.md H3 (draft 3)", "n_boot": a.n_boot, "bootstrap_seed": a.seed,
              "datasets": {}}
    groups = load_groups(a.dir)
    for ds in sorted({d for d, _ in groups}):
        steps, epochs = groups.get((ds, "steps"), []), groups.get((ds, "epochs"), [])
        rep = dose.h3_dataset_report(fit_rows(steps), fit_rows(epochs), a.n_boot, a.seed)
        rep["completeness"] = {p: completeness(r, ds, p) for p, r in (("steps", steps), ("epochs", epochs)) if r}
        rep["ls_diagnostic_secondary_all_seeds"] = {
            t: dose.alpha_ci([r for r in fit_rows(steps) if r["trigger"] == t], n_boot=min(a.n_boot, 1000), seed=a.seed)
            for t in sorted({r["trigger"] for r in steps})} if steps else None
        report["datasets"][ds] = rep
        print(f"{ds}: H3-P pass={rep['h3_primary']['pass']} {rep['h3_primary']['note']}")
    report["cross_dataset"] = dose.h3_cross_dataset(report["datasets"]) if report["datasets"] else None
    out = a.dir / "h3_report.json"
    out.write_text(json.dumps(report, indent=1, default=float))
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
