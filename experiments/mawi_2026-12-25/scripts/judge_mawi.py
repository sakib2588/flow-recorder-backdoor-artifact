"""usage: judge_mawi.py ROOT   runs the frozen judges on the four slices, limits of RULES_MAWI.md. Nothing is judged here that they do not print, only the group C cells of Tstat and nfpcapd are added up."""
import ast, pathlib, re, subprocess, sys; from fractions import Fraction as F
D = pathlib.Path(sys.argv[1]).resolve(); H = D.parent; S = ["mawi0", "mawi1", "mawi2", "mawi3"]; py = [sys.executable, "-B"]
def run(*a): r = subprocess.run([*py, *map(str, a)], capture_output=True, text=True); return r.returncode, r.stdout + r.stderr
print("=== nProbe, go-flows, NFStream, Argus"); print(run(H / "predict_2026-12-24/frozen/judge.py", H / "genis_2026-12-23/unsw", D / "out/old4.json", *[f"{D}/pred/{s}.old4.json:{D}/out/{s}" for s in S])[1])
print("=== YAF, both writers. The name GeNIS in this print is only the default label of the old judge"); print(run(H / "yaf_2026-12-25/judge_larger.py", *[f"{s}={D}/pred/{s}.yaf1.json:{D}/out/{s}.yaf.json:{D}/out/{s}/nprobe.json" for s in S], "--second", *[f"{s}={D}/pred/{s}.yaf2.json" for s in S])[1])
for who, p in (("nfpcapd", "nfsim"), ("tstat", "tstatsim")):
    print("===", who); T = [0] * 5
    for s in S:
        code, t = run(H / "rec2_2026-12-25/scripts/judge.py", who, D / f"pred/{s}.{p}.json", D / f"out/{s}.{who}.json", D / f"out/{s}/nprobe.json")
        if "NOT JUDGED" in t: print(s, "NOT JUDGED, recorder differs from itself"); continue
        if code: print(s, "judge failed", t[-600:]); continue
        g = re.search(r"right words (\d+) of (\d+), right counts (\d+) of \d+ \| all 21: (\d+), (\d+) \| right words by baseline (\{.*?\}) \| (records.*)", t); b = ast.literal_eval(g[6]); v = [int(g[2]), int(g[1]), int(g[3]), b["column list"], b["nProbe"]]; T = [x + y for x, y in zip(T, v)]
        print(f"{s} words {g[1]} of {g[2]}, counts {g[3]} | all 21: {g[4]}, {g[5]} | column list {v[3]}, nProbe {v[4]} | {g[7]}"); print("".join("      " + x + "\n" for x in t.splitlines() if "WRONG" in x), end="")
    c, w, k, col, npr = T
    print("TOTAL", f"words {w} of {c}, counts {k} of {c}, column list {col}, nProbe {npr} |", "NO READING" if not c else "NOT INFORMATIVE" if max(col, npr) >= w else "PREDICTED" if F(w, c) >= F(95, 100) and F(k, c) >= F(9, 10) else "PREDICTED IN PART" if F(w, c) >= F(95, 100) else "NOT PREDICTED")
