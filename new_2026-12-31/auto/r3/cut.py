"""cut.py RECORDER : learn where a row ends. For each probe connection find the prefix whose packet and byte counts per side equal the row (counts are named by the learner's own best rules), then test end rules on it."""
import sys,json,collections,itertools,pathlib
sys.argv=sys.argv if len(sys.argv)>1 else ["","goflows"]; import infer
H=pathlib.Path(__file__).resolve().parent; rec=sys.argv[1]
def load(tag):
    fl=json.load(open(H/f"{tag}.json")); t,m=infer.table(rec,H/f"{tag}.pcap",H/"work"/f"{rec}_{tag}"); return [(f["pk"],t[f["port"]]) for f in fl if f["port"] in t],len(fl),m
cn={"nprobe":("IN_PKTS","OUT_PKTS"),"goflows":("apply(packetTotalCount,forward)","apply(packetTotalCount,backward)")}.get(rec)
def prefix(pk,r):
    a=b=0; ok=[]
    for i,p in enumerate(pk):
        a+=p["side"]==0; b+=p["side"]==1
        if (a,b)==(r[cn[0]],r[cn[1]]): ok.append(i+1)
    return ok
EV={"client FIN":lambda s:s["f"][0]>0,"server FIN":lambda s:s["f"][1]>0,"any FIN":lambda s:sum(s["f"])>0,"both FIN":lambda s:min(s["f"])>0,"client RST":lambda s:s["r"][0]>0,"any RST":lambda s:sum(s["r"])>0,"never":lambda s:False,"both FIN, each followed by an ACK packet of the other side":lambda s:min(s["f"])>0 and min(s["a"])>0,"both FIN, then any ACK packet":lambda s:min(s["f"])>0 and s["z"]>0}
def ends(pk,fin,rst,extra):
    """first packet at which the FIN or RST event holds, plus `extra` more packets"""
    s=dict(f=[0,0],r=[0,0],a=[0,0],z=0)
    for i,p in enumerate(pk):
        if p["fl"]&16: s["a"][p["side"]]+=s["f"][1-p["side"]]>0; s["z"]+=min(s["f"])>0      # an ACK packet after the other side's FIN; after both FIN
        s["f"][p["side"]]+=bool(p["fl"]&1); s["r"][p["side"]]+=bool(p["fl"]&4)
        if EV[fin](s) or EV[rst](s): return min(len(pk),i+1+extra)
    return len(pk)
if __name__=="__main__":
    for tag in("train","test"):
        D,n,m=load(tag); P=[(pk,prefix(pk,r)) for pk,r in D]; print(tag,"connections",n,"one row",len(D),"several",m,"| whole",sum(bool(o) and o[-1]==len(pk) for pk,o in P),"shorter prefix",sum(bool(o) and o[-1]<len(pk) for pk,o in P),"no prefix",sum(not o for _,o in P))
        S=sorted(((sum(ends(pk,f,r,x) in o for pk,o in P),f,r,x) for f,r,x in itertools.product(("client FIN","server FIN","any FIN",*[k for k in EV if "both FIN" in k],"never"),("client RST","any RST","never"),(0,1,2))),reverse=True)[:4]; print("  best end rules",*S,sep="\n    ")
        if tag=="train": best=S[0][1:]
        print("  rule learned on train, here:",sum(ends(pk,*best) in o for pk,o in P),"of",len(P)); json.dump(dict(end_rule=best),open(f"end_{rec}.json","w"))
        bad=[(len(pk),o,"".join(("c" if p["side"]==0 else "s")+("F" if p["fl"]&1 else "R" if p["fl"]&4 else "S" if p["fl"]&2 else ".") for p in pk)[-24:]) for pk,o in P if ends(pk,*best) not in o]; print("  examples",*bad[:8],sep="\n    ")
