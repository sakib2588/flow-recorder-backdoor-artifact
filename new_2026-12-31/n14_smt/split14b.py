import json,collections
R=json.load(open("work/np_n14_nprobe.json")); A={r["n"]:r for r in map(json.loads,open("out/np_margin.jsonl"))}; L=sorted([(n,s) for n,r in A.items() for s in("ours","z3") if r[s]=="BUILT"]); T=collections.defaultdict(list)
for r in R: T[int(r["L4_SRC_PORT"]) if str(r["L4_SRC_PORT"])!="5555" else int(r["L4_DST_PORT"])].append(r)
C=collections.Counter(); ex=[]
def feat(P):
    fc=fs=False; g_after=0; g_all=0
    for i,p in enumerate(P):
        if i: 
            g=(p["us"]-P[i-1]["us"])/1e6; g_all=max(g_all,g)
            if fc and fs: g_after=max(g_after,g)
        fc|=p["side"]=="client" and bool(p["flags"]&1); fs|=p["side"]=="server" and bool(p["flags"]&1)
    return round(g_all,2),round(g_after,2)
for k,(n,s) in enumerate(L):
    P=A[n][s+"_p"]; g,h=feat(P); D=(P[-1]["us"]-P[0]["us"])/1e6; sp=len(T[10000+k])>1; C[s,"split" if sp else "one","greatest gap after both FIN >=4.9 s" if h>=4.9 else "smaller"]+=1
    if sp: ex.append((len(P),round(D,1),round(D/(len(P)-1),2),g,h,A[n]["packets"]))
for x in sorted(C.items()): print(x)
print("duration/(packets-1), gap, gap after both FIN",sorted(ex)[:6],sorted(ex)[-4:])
o=[feat(A[n]["ours_p"]) for n,s in L if s=="ours"]; print("ours, greatest gap after both FIN",sorted(x[1] for x in o)[-5:]," greatest gap",sorted(x[0] for x in o)[-5:])
