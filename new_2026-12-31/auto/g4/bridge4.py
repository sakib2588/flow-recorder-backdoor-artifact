"""bridge4.py RECORDER NROWS TAG [CAPTURES] : learned rules of auto/r3, learned limits of auto/g2, general solver with time -> packets for real rows of up to 200 packets, chosen by hash.
Writes TAG_REC.pcap and .json; compare4.py reads the recorder's rows of them. No column or recorder is named in this file except the 40-byte header of a packet without payload."""
import sys,json,hashlib,collections,multiprocessing as mp,struct,time,pathlib
Q=pathlib.Path(__file__).resolve().parent; R3D=Q.parent/"r3"; sys.path[:0]=[str(R3D),str(Q)]; rec,NR,TAG=sys.argv[1],int(sys.argv[2]),sys.argv[3]; DAYS=sys.argv[4:]
import gsolve,probe3; sys.argv=["check.py",rec,"real",*DAYS]
exec((R3D/"check.py").read_text().split("bad=collections.defaultdict(list); n=0;")[0].replace("__file__",repr(str(R3D/"check.py"))))
E2=(END[1]!="never",END[0]!="never"); LIM=json.load(open(Q.parent/f"g2/limits_{rec}.json")); RG={"IP length":(40,65535)}; BL={c:tuple(k for k in(0,1) if B[c][k]) or None for c in rules}
def one(z):
    i,row,n=z; r={c:(None if row[c]!=row[c] else row[c]) for c in rules if c in row}; t=time.time(); a=gsolve.solve({c:rules[c] for c in r},BL,E2,r,max_packets=200,max_steps=20000,ranges=RG,limits=LIM)
    return dict(id=i,status=a["status"],why=a["columns"] or a["reason"],nh=a["not_handled"],packets=a["packets"],row=r,n=n,sec=time.time()-t)
if __name__=="__main__":
    Z=[]
    for d,pk,row in cases():
        if len(pk)<=200: Z.append((hashlib.md5(f"{d}{pk[0]['t']}{pk[0]['seq']}".encode()).hexdigest(),row,len(pk)))
    Z.sort(key=lambda z:z[0]); tot=len(Z); Z=Z[:NR]
    with mp.get_context("fork").Pool(4) as p: O=p.map(one,Z,chunksize=8)
    near=sum(bool(o["packets"]) and o["packets"][0].get("near_limit",False) for o in O); print(rec,TAG,"real rows",tot,"taken",len(O),dict(collections.Counter(o["status"] for o in O)),"near a time limit",near,"| columns",len(O[0]["row"]),"not handled",O[0]["nh"],"| slowest",round(max(o["sec"] for o in O),1),"s")
    print("  why not built",collections.Counter(str(o["why"]) for o in O if o["status"]!="BUILT").most_common(6)); F=[];plan=[]
    for k,o in enumerate(x for x in O if x["status"]=="BUILT"):
        port=10000+k; seq=[1000,5000]
        for j,q in enumerate(o["packets"]):
            s=int(q["side"]=="server"); f=q["flags"]; p=dict(seq=seq[s],ack=seq[1-s] if f&16 else 0,fl=f,win=q["window"],pay=q["IP length"]-40,tos=q["TOS byte"],id=j+1,ttl=q["TTL"]); seq[s]+=p["pay"]+bool(f&3)
            a=("10.1.0.1","10.2.0.1",port,5555); F.append((q["us"],k,j,probe3.frame(p,*(a if not s else (a[1],a[0],a[3],a[2])))))
        plan.append(dict(port=port,row=o["row"],near=bool(o["packets"][0].get("near_limit")),id=o["id"]))
    F.sort(key=lambda x:x[:3])
    with open(Q/f"{TAG}_{rec}.pcap","wb") as w: w.write(struct.pack("<IHHiIII",0xa1b2c3d4,2,4,0,0,262144,1)); [w.write(struct.pack("<IIII",u//10**6,u%10**6,len(b),len(b))+b) for u,_,_,b in F]
    json.dump(plan,open(Q/f"{TAG}_{rec}.json","w")); json.dump([o for o in O if o["status"]!="BUILT"],open(Q/f"{TAG}_{rec}_notbuilt.json","w"))
