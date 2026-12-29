"""trig_build.py N : build real packets for N attack rows carrying the realizability-aware trigger (client TTL 64, client window 65535, TOS 0), write trig_nprobe.pcap + .json for the recorder to read. Uses the frozen solver only."""
import sys,json,struct,hashlib
N=int(sys.argv[1]) if len(sys.argv)>1 else 500
sys.argv=["bridge4.py","nprobe","0","x"]; import bridge4 as b, gsolve, probe3
TRIG={"MIN_TTL":64.0,"MAX_TTL":64.0,"TCP_WIN_MIN_IN":65535.0,"TCP_WIN_MAX_IN":65535.0,"SRC_TOS":0.0}
rows=[]
for d,pk,row in b.cases():
    if 2<=len(pk)<=200: rows.append((hashlib.md5(f"{d}{pk[0]['t']}".encode()).hexdigest(),row))
    if len(rows)>=N*2: break
rows.sort(); F=[]; plan=[]; built=0
for h,row in rows:
    if built>=N: break
    r={c:(None if row[c]!=row[c] else row[c]) for c in b.rules if c in row}
    for k,v in TRIG.items():
        if k in r: r[k]=v
    a=gsolve.solve({c:b.rules[c] for c in r},b.BL,b.E2,r,max_packets=200,max_steps=20000,ranges=b.RG,limits=b.LIM)
    if a["status"]!="BUILT": continue
    port=10000+built; seq=[1000,5000]
    for j,q in enumerate(a["packets"]):
        s=int(q["side"]=="server"); f=q["flags"]; p=dict(seq=seq[s],ack=seq[1-s] if f&16 else 0,fl=f,win=q["window"],pay=q["IP length"]-40,tos=q["TOS byte"],id=j+1,ttl=q["TTL"]); seq[s]+=p["pay"]+bool(f&3)
        addr=("10.1.0.1","10.2.0.1",port,5555); F.append((q["us"],built,j,probe3.frame(p,*(addr if not s else (addr[1],addr[0],addr[3],addr[2])))))
    plan.append(dict(port=port,row={k:r[k] for k in TRIG if k in r})); built+=1
F.sort(key=lambda x:x[:3])
with open("trig_nprobe.pcap","wb") as w:
    w.write(struct.pack("<IHHiIII",0xa1b2c3d4,2,4,0,0,262144,1))
    for u,_,_,bb in F: w.write(struct.pack("<IIII",u//10**6,u%10**6,len(bb),len(bb))+bb)
json.dump(plan,open("trig_nprobe.json","w")); print("built",built,"packets",len(F))
