"""audit9.py : verdicts of the frozen nProbe rules on public tables without packets."""
import sys,json,csv,pathlib,collections,random,hashlib,heapq,math,multiprocessing as mp,time
H=pathlib.Path(__file__).resolve().parent; R=H.parent; sys.path[:0]=[str(R/"auto/g4"),str(R/"auto/r3")]; NT=int(sys.argv[1]) if len(sys.argv)>1 else 1000; sys.argv=["bridge4.py","nprobe","0","x"]
import bridge4 as b, gsolve
D=pathlib.Path.home()/"pc-rescue-2026-12-29/research/thesis/one_field_check_2026-12-23/run/NFV2"; TAB=("NF-BoT-IoT-v2","NF-CSE-CIC-IDS2018-v2","NF-ToN-IoT-v2","NF-UNSW-NB15-v2")
C="IN_BYTES IN_PKTS OUT_BYTES OUT_PKTS TCP_FLAGS CLIENT_TCP_FLAGS SERVER_TCP_FLAGS MIN_TTL MAX_TTL LONGEST_FLOW_PKT SHORTEST_FLOW_PKT TCP_WIN_MAX_IN TCP_WIN_MAX_OUT".split(); assert all(c in b.rules for c in C)
HI={"TCP_FLAGS":255,"CLIENT_TCP_FLAGS":255,"SERVER_TCP_FLAGS":255,"MIN_TTL":255,"MAX_TTL":255,"LONGEST_FLOW_PKT":65535,"SHORTEST_FLOW_PKT":65535,"TCP_WIN_MAX_IN":65535,"TCP_WIN_MAX_OUT":65535}
def load(t):
    q=[]; S=[[0,0.,0.,0.] for _ in C]
    with open(D/f"{t}.csv",newline="") as f:
        rd=csv.reader(f); h=next(rd); ix=[h.index(c) for c in C]; ip=h.index("PROTOCOL"); ia=h.index("Attack")
        for n,r in enumerate(rd):
            if float(r[ip])!=6: continue
            v=[float(r[i]) for i in ix]
            for s,x in zip(S,v): s[0]+=1; s[1]+=x; s[2]+=x*x; s[3]=max(s[3],x)
            if v[1]>=1 and 2<=v[1]+v[3]<=200:
                k=int(hashlib.md5(f"{t}{n}".encode()).hexdigest()[:12],16)
                if len(q)<NT: heapq.heappush(q,(-k,v,r[ia]))
                elif -k>q[0][0]: heapq.heapreplace(q,(-k,v,r[ia]))
    st=[(s[1]/s[0],math.sqrt(max(0,s[2]/s[0]-(s[1]/s[0])**2)),s[3]) for s in S]; return t,[(v,a) for _,v,a in sorted(q,key=lambda z:-z[0])],st
def ask(v):
    t=time.time(); a=gsolve.solve({c:b.rules[c] for c in C},b.BL,b.E2,dict(zip(C,v)),max_packets=200,max_steps=20000,ranges=b.RG,limits=b.LIM); return a["status"],a["columns"] or [a["reason"]],time.time()-t
def main():
    with mp.get_context("fork").Pool(4) as p: T=p.map(load,TAB)
    G=random.Random(20261231); Q=[]
    for t,Z,st in T:
        V=[v for v,_ in Z]; Q+=[(t,"real rows","",v) for v in V]
        by=collections.defaultdict(list); [by[v[1],v[3]].append(v) for v in V]
        for g in by.values():
            cols=[[v[i] for v in g] for i in range(13)]
            for i,x in enumerate(cols):
                if i not in(1,3): G.shuffle(x)
            Q+=[(t,"shuffled","several rows of that size" if len(g)>1 else "alone",list(z)) for z in zip(*cols)]
        gen=lambda v:[min(max(round(x),0),HI.get(c,10**12)) for c,x in zip(C,v)]
        a,z=C.index("MAX_TTL"),C.index("MIN_TTL")
        for v in V: w=list(v); w[a]=66.; Q.append((t,"greatest TTL 66","generous",w)); w=list(w); w[z]=61.; Q.append((t,"greatest 66, least 61","generous",w))
        for name,k,f in(("step +5 sd, 8 columns",8,lambda x,s:x+5*s[1]),("value +5 sd, 3 columns",3,lambda x,s:s[0]+5*s[1]),("value +3 sd, 6 columns",6,lambda x,s:s[0]+3*s[1]),("value +10 sd, 3 columns",3,lambda x,s:s[0]+10*s[1]),("greatest value, 3 columns",3,lambda x,s:s[2])):
            for d in range(10):
                K=G.sample(range(13),k)
                for v in G.sample(V,min(100,len(V))):
                    w=[f(x,st[i]) if i in K else x for i,x in enumerate(v)]; Q+=[(t,name,"as printed",w),(t,name,"generous",gen(w))]
    print("rows to judge",len(Q),flush=True)
    with mp.get_context("fork").Pool(9) as p: O=p.map(ask,[q[3] for q in Q],chunksize=32)
    N=collections.Counter(); W=collections.defaultdict(collections.Counter); over=collections.Counter()
    for (t,a,r,v),(s,w,_) in zip(Q,O):
        if s=="UNDECIDED" and v[1]+v[3]>200: s="over 200 packets"
        N[t,a,r,s]+=1
        if s=="IMPOSSIBLE": W[t,a,r][" + ".join(w)]+=1
    out=[dict(table=t,arm=a,reading=r,**{s:N[t,a,r,s] for s in("BUILT","IMPOSSIBLE","UNDECIDED","over 200 packets")},why=W[t,a,r].most_common(5)) for t,a,r in dict.fromkeys(k[:3] for k in N)]
    json.dump(out,open(H/f"n9_{NT}.json","w"),indent=1); json.dump([(t,a,r,v,s,w) for (t,a,r,v),(s,w,_) in zip(Q,O)],open(H/f"work/verdicts_{NT}.json","w"))
    for o in out:
        n=sum(o[s] for s in("BUILT","IMPOSSIBLE","UNDECIDED","over 200 packets")); print(f"{o['table'][:16]:17}{o['arm'][:26]:27}{o['reading'][:12]:13} n {n:5} built {o['BUILT']/n:.3f} impossible {o['IMPOSSIBLE']/n:.3f} undecided {o['UNDECIDED']/n:.3f} | {o['why'][:2]}")
    print("slowest",max(o[2] for o in O))
if __name__=="__main__": main()
