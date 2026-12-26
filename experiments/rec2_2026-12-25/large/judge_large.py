"""usage: judge_large.py ROOT   runs the frozen judge.py on every capture and adds the group C cells up per dataset, limits of RULES_LARGER.md"""
import ast, json, pathlib, re, subprocess, sys; from fractions import Fraction as F
L = pathlib.Path(sys.argv[1]).resolve(); H = pathlib.Path(__file__).resolve().parent.parent; A = H.parent
SETS = {"GeNIS": ["bruteforce-smb", "bruteforce-ssh", "dos-hulk", "dos-slowloris"], "CIC-IDS-2017": ["monday", "tuesday", "thursday", "friday"]}
base = lambda n: A / ("genis_2026-12-23/out" if n in SETS["GeNIS"] else "predict_2026-12-24/bat") / n / "nprobe.json"
def total(rows):
    c, w, k, col, npr = (sum(r[i] for r in rows) for i in range(5))
    v = "NO READING" if not c else "NOT INFORMATIVE" if max(col, npr) >= w else "PREDICTED" if F(w, c) >= F(95, 100) and F(k, c) >= F(9, 10) else "PREDICTED IN PART" if F(w, c) >= F(95, 100) else "NOT PREDICTED"
    return f"words {w} of {c}, counts {k} of {c}, column list {col}, nProbe {npr} | {v}"
def capture(who, n):
    p = "nfsim" if who == "nfpcapd" else "tstatsim"
    r = subprocess.run([sys.executable, "-B", H / "scripts/judge.py", who, L / f"pred/{n}.{p}.json", L / f"out/{n}.{who}.json", base(n)], capture_output=True, text=True); t = r.stdout + r.stderr
    if "NOT JUDGED" in t: print(who, n, "NOT JUDGED, recorder differs from itself"); return None
    assert r.returncode == 0, t[-800:]; g = re.search(r"right words (\d+) of (\d+), right counts (\d+) of \d+ \| all 21: (\d+), (\d+) \| right words by baseline (\{.*?\}) \| (records.*)", t); b = ast.literal_eval(g[6])
    print(f"{who:8s}{n:15s} words {g[1]} of {g[2]}, counts {g[3]} | all 21: {g[4]}, {g[5]} | column list {b['column list']}, nProbe {b['nProbe']} | {g[7]}")
    for x in t.splitlines():
        if "WRONG" in x: print("     ", x)
    return int(g[2]), int(g[1]), int(g[3]), b["column list"], b["nProbe"]
if __name__ == "__main__":
    for who in ("nfpcapd", "tstat"):
        for d, names in SETS.items(): print(f"== {who} {d}: {total([r for r in (capture(who, n) for n in names) if r])}\n")
