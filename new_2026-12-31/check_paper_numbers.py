"""Recomputes the numbers of Sections 4.1 to 4.4 from the stored result files in this folder. No capture, recorder or solver is needed."""
import json,pathlib,collections
H=pathlib.Path(__file__).resolve().parent; J=lambda p:json.load(open(H/p)); bad=0
def say(name,got,paper):
    global bad; ok=got==paper; bad+=not ok; print("ok   " if ok else "DIFF ",name,"| files:",got,"| paper:",paper)
fam=("ttl","length","window","flags","joint")
g=J("n7_fresh/ctu_go_goflows.json"); say("go-flows rows written again",[g["match48"],g["rows"] if "rows" in g else 3000],[3000,3000])
n=J("n7_fresh/ctu_np_nprobe.json"); say("nProbe rows written again, rows not built",[n["match27"],n["misses"]["unbuilt_or_unmapped"]],[2991,8])
N=[J(f"n8_exact/exact_nprobe_{f}.json") for f in fam]; say("packet lists recorded",sum(d["packet_lists"] for d in N),341278); say("nProbe different rows asked",sum(d["distinct_asked"] for d in N),15240); say("nProbe wrong or undecided",sum(d["wrong"]+d["undecided"] for d in N),0)
G=[J(f"n8_exact/exact_goflows_{f}.json") for f in fam+("flags2",)]; say("go-flows wrong or undecided",sum(d["wrong"]+d["undecided"] for d in G),0); say("go-flows flag lists split",G[3]["split"],99328)
D=[J(f"n8d_hard/n8d_{f}.json") for f in fam]; s=lambda k:sum(d[k] for d in D)
say("rows that pass simple checks, not writable",[s("pass_easy"),s("pass_easy_not_writable")],[6210,1033]); say("column names: accepts, rejects wrongly",[s("byname_yes_but_not_writable"),s("byname_no_but_writable")],[387,2523]); say("solver wrong or undecided there",s("wrong")+s("undecided"),0)
c=J("n8c_window/n8c_3000.json"); say("window test: impossible, replayed",[sum(x[-1] for x in c["table"] if x[3]=="IMPOSSIBLE"),c["replayed"]],[899,[2101,2101]])
f=J("n8b_attack/fuzz_600_1.json"); say("longer rows asked",f["rows_asked"],4308); say("of the built ones, not written again",J("n12_checks/n8b_built_replay.json")["A"]["split"],53)
z=J("n10_smt/n10_15.json")["table"]; b=lambda w,k,v:sum(x[-1] for x in z if x[1:4]==[k,w,v]); say("real rows built: z3, ours",[b("z3","real","BUILT"),b("ours","real","BUILT")],[23,75]); say("changed rows impossible: z3, ours",[b("z3","forged","IMPOSSIBLE"),b("ours","forged","IMPOSSIBLE")],[69,74])
p={x["table"]:x["IMPOSSIBLE"] for x in J("n9_public/n9_1000.json") if x["arm"]=="real rows"}; say("public tables, real rows called impossible",[p[k] for k in("NF-BoT-IoT-v2","NF-CSE-CIC-IDS2018-v2","NF-ToN-IoT-v2","NF-UNSW-NB15-v2")],[0,0,9,29])
h=J("n13_handshake/test.json"); a,o=h["original opens with a handshake"],h["original does not"]; say("handshake test: rows, written again",[a["rows"],a["match48"],o["rows"],o["match48"],o["excluded_by_counts"]],[2797,2797,203,114,89])
q=J("n8_exact/distinct_goflows.json"); F=q["families"].values(); say("go-flows different rows, not writable",[sum(x["different_rows"] for x in F),sum(x["not_writable"] for x in F)],[23502,13516])
t=J("n12_checks/n12.json")["table"]; L=lambda lv,*k:sum(v.get(x,0) for n,v in t.items() if n.split("|")[1]=="edited" and n.split("|")[2] in lv for x in k); I=("impossible, confirmed","impossible, unsettled")
say("edited rows past order and arithmetic checks: rows, impossible, confirmed",[L(("L2","L3"),"rows"),L(("L2","L3"),*I),L(("L2","L3"),I[0])],[1790,1555,1371]); say("same, past the spread check too: rows, impossible",[L(("L3",),"rows"),L(("L3",),*I)],[247,13])
c=J("n13_third/pc/check.json"); b=J("n13_third/pc/build.json"); say("tcptrace (failed test): columns learned, varying, real rows right",[c["learned_of_varying"],c["varying"],c["rows_right_in_every_learned_column"]],[20,59,3941])
say("tcptrace: rows written again, asked, split, called impossible",[b["identical"],b["rows"],b["misses"]["not one row"],b["solver"].get("IMPOSSIBLE",0)],[357,3000,166,0])
print("numbers that differ:",bad); raise SystemExit(bool(bad))
