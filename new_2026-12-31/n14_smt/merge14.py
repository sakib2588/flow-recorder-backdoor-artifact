"""merge14.py : the 29 go-flows rows finished before 4:32 PM shared the PC with other work. Their rerun replaces them (decided 5:50 PM, before the rerun started). Writes out/goflows.jsonl and prints every changed verdict."""
import json
D=[json.loads(l) for l in open("out/go.jsonl")]; I=json.load(open("out/rerun_index.json")); R={}
for l in open("out/rerun.jsonl"): r=json.loads(l); r["n"]=I[r["n"]]; R[r["n"]]=r
assert len(D)==300 and len(R)==29 and set(R)=={r["n"] for r in D[:29]}
for r in D:
    q=R.get(r["n"])
    if q:
        assert q["id"]==r["id"]
        if (q["ours"],q["z3"])!=(r["ours"],r["z3"]): print("changed",r["n"],r["kind"],r["size"],"ours",r["ours"],q["ours"],"z3",r["z3"],q["z3"])
O=[R.get(r["n"],r) for r in D]
with open("out/goflows.jsonl","w") as o: [o.write(json.dumps(r)+"\n") for r in O]
print("seconds of the 29 rows, z3, first and again",round(sum(r["z3_s"] for r in D[:29])),round(sum(r["z3_s"] for r in R.values())),"| ours",round(sum(r["ours_s"] for r in D[:29])),round(sum(r["ours_s"] for r in R.values())))
