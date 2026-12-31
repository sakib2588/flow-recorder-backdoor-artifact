"""Different go-flows rows asked per family. Reads the keys saved by count_a.py and count_b.py (work/keys_*.json) and writes distinct_goflows.json.
The flags family was asked twice (exact.py and exact_flags2.py), and its two row lists are joined before counting."""
import json,glob,pathlib,collections
H=pathlib.Path(__file__).resolve().parent; F=collections.defaultdict(dict); clash=0
for p in sorted(glob.glob(str(H/"work/keys_[ab]_*.json"))):
    f=pathlib.Path(p).stem.split("_")[-1]
    for k,real in json.load(open(p)):
        k=tuple(k); clash+=k in F[f] and F[f][k]!=real; F[f][k]=real
R={f:dict(different_rows=len(d),not_writable=sum(not v for v in d.values())) for f,d in F.items()}
out=dict(families=R,different_rows=sum(r["different_rows"] for r in R.values()),not_writable=sum(r["not_writable"] for r in R.values()),same_row_two_truths=clash)
json.dump(out,open(H/"distinct_goflows.json","w"),indent=1); print(json.dumps(out))
