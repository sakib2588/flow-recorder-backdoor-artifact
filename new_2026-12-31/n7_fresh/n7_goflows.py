"""n7_goflows.py TAG NROWS CAPTURE.pcap ... : frozen solver on all 48 learned go-flows columns, replay, score."""
import sys,json,pathlib,collections,multiprocessing as mp
from concurrent.futures import ThreadPoolExecutor
H=pathlib.Path(__file__).resolve().parent; R=H.parent; tag,NR,caps=sys.argv[1],int(sys.argv[2]),sys.argv[3:]
sys.path[:0]=[str(H),str(R/"n4_novelty"),str(R/"n3_novelty")]; sys.argv=["n4a_goflows.py"]
import n4a_goflows as n4, select7
from record_goflows import record
def one(cap):
    d=pathlib.Path(cap).stem; C={(n4.ip4(a),b,n4.ip4(c),e):pk for (a,b,c,e),pk in n4.connections(cap).items()}; T=collections.defaultdict(list)
    for r in record(cap,H/f"work/{tag}_orig_{d}"): T[r["sourceIPAddress"],int(r["sourceTransportPort"]),r["destinationIPAddress"],int(r["destinationTransportPort"])].append(r)
    return d,(C,T)
if __name__=="__main__":
    with ThreadPoolExecutor(3) as ex: P=dict(ex.map(one,caps))
    Z,c=select7.pick(P,NR); del P
    for k,v in sorted(c.items()): print(*k,v)
    jobs=[dict(id=i,row=n4.target_row(r,n4.COLS)) for i,d,k,r in Z]
    with mp.get_context("fork").Pool(8) as p: S=p.map(n4.solve_one,jobs,chunksize=8)
    B=[s for s in S if s["status"]=="BUILT"]; pc=H/f"work/{tag}_rebuilt.pcap"; plan=n4.write_pcap(B,pc); port={x["id"]:x["port"] for x in plan}; T=collections.defaultdict(list)
    for r in record(pc,H/f"work/{tag}_reb"): T[int(r["sourceTransportPort"]) if r["sourceTransportPort"]!="5555" else int(r["destinationTransportPort"])].append(r)
    miss=collections.Counter(); ok=collections.Counter(); tot=collections.Counter(z[1] for z in Z); out=[]
    for j,s,z in zip(jobs,S,Z):
        g=T.get(port.get(j["id"]),[]); a=n4.score_row(j["row"],n4.numrow(g[0],n4.COLS) if len(g)==1 else None,n4.COLS) if s["status"]=="BUILT" else dict(match48=False,misses=[s["status"]+" "+str(s["why"])[:80]])
        if s["status"]=="BUILT" and len(g)!=1: a["misses"]=[f"{len(g)} rows"]
        miss.update(a["misses"]); ok[z[1]]+=a["match48"]; out.append(dict(id=j["id"],capture=z[1],match=a["match48"],misses=a["misses"]))
    m=sum(ok.values()); res=dict(recorder="go-flows",tag=tag,rows=len(Z),built=len(B),match48=m,share=m/len(Z),passed=m>=.99*len(Z),per_capture={d:[ok[d],tot[d]] for d in tot},misses=dict(miss.most_common()),not_handled=[str(x) for x in {str(s["nh"]) for s in S}],slowest_s=max(s["sec"] for s in S))
    json.dump(res,open(H/f"{tag}_goflows.json","w"),indent=1); json.dump(out,open(H/f"work/{tag}_goflows_rows.json","w")); print(json.dumps(res,indent=1))
