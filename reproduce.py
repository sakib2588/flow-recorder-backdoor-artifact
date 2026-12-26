"""Regenerate the tables and figures that scripts produce, and compare the tables with the copies printed in the article.
Run from the repository root:  python3 reproduce.py      (figures need matplotlib 3.9.2 and numpy)"""
import pathlib, subprocess, sys, re
ROOT = pathlib.Path(__file__).resolve().parent
E = "experiments"; P = f"{E}/paper"; S = f"{P}/figures/src"; O = "rebuilt"
for d in (O, f"{P}/tables", f"{P}/figures"): (ROOT / d).mkdir(parents=True, exist_ok=True)
CONF = "core/results/recorded/confirm"
JOBS = {
    "tab_accepted": [f"{O}/tab_accepted.tex"], "tab_both": [f"{O}/tab_both.tex"],
    "tab_confirm": [f"{E}/confirm_pair_2026-12-24/out", f"{O}/tab_confirm.tex", f"{O}/tab_hoyheim.tex"],
    "tab_defenses_ttl": [f"{E}/fill_2026-12-23/out", f"{O}/tab_defenses_ttl.tex"],
    "tab_dose": [f"{E}/dose_ttl_2026-12-23/out", CONF, f"{S}/tab_dose_nprobe73_values.tex", f"{O}/tab_dose.tex"],
    "tab_doubledmain": [f"{O}/tab_doubledmain.tex"], "tab_doubled": [], "tab_genis": [], "tab_genis_train": [],
    "tab_known": [f"{E}/known_2026-12-23/out_b/VERDICT_KNOWN.txt", f"{O}/tab_known.tex"],
    "tab_onehop": [f"{O}/tab_onehop.tex"], "tab_onepacket": [], "tab_pair": [], "tab_population": [], "tab_predict": [],
    "tab_prune_cic": [f"{E}/prune_cic_2026-12-25/out/prune_cic.jsonl", f"{O}/tab_prune_cic.tex"],
    "tab_recorders": [], "tab_tworec": [f"{O}/tab_tworec.tex"],
    "fig_defenses": [f"{O}/fig_defenses.pdf"], "fig_oneflow": [f"{O}/fig_oneflow.pdf"], "fig_pair": [f"{O}/fig_pair.pdf"],
    "fig_reach": [f"{O}/fig_reach.pdf"], "fig_strength": [f"{O}/fig_strength.pdf"],
    "fig_thresholds": [f"{O}/fig_thresholds.pdf", f"{O}/tab_thresholds.tex"],
}
def body(p): return [re.sub(r"\s+", " ", l).strip() for l in p.read_text().splitlines() if l.strip() and not l.lstrip().startswith("%")]
failed = []
for name, args in JOBS.items():
    r = subprocess.run([sys.executable, f"{S}/{name}.py", *args], cwd=ROOT, capture_output=True, text=True)
    if r.returncode: failed.append(name); print(f"FAILED  {name}: {r.stderr.strip().splitlines()[-1][:200]}")
    else: print(f"ran     {name}")
same, differ = [], []
INPUTS = {"tab_defenses.tex", "tab_defenses_ttl.tex"}   # read by fig_defenses, not generated here
made = sorted((ROOT / O).glob("*.tex")) + [f for f in sorted((ROOT / P / "tables").glob("*.tex")) if f.name not in INPUTS]
for f in made:
    ref = ROOT / "paper_tables" / f.name
    if ref.exists(): (same if body(f) == body(ref) else differ).append(f.name)
print(f"\nscripts failed: {failed or 'none'}\ntables identical to the article: {len(same)}\ntables that differ: {differ or 'none'}")
