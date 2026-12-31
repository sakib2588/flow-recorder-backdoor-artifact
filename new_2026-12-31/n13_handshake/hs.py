"""N13 later step. Takes the packets that the frozen solver returned for a go-flows row and arranges them as a TCP conversation. No solver file is changed.
Kept from the solver, per side: the values of length, TTL and window, and the whole-second gaps. Set here: order, exact times, and flags from the row's own flag counts."""
import sys,pathlib,random,struct
R=pathlib.Path(__file__).resolve().parent.parent
sys.path[:0]=[str(R/"n4_novelty"),str(R/"n3_novelty")]
_a=sys.argv; sys.argv=["n4a_goflows.py"]; import n4a_goflows as n4; sys.argv=_a
gs=n4.gsolve; probe3=n4.probe3; US=10**6; SIDE=("client","server"); D_=("forward","backward")
def cnt(row,s,k): return int(row[f"apply({k},{D_[s]})"] or 0)
def counts(row): return [dict(n=cnt(row,s,"packetTotalCount"),S=cnt(row,s,"tcpSynTotalCount"),A=cnt(row,s,"tcpAckTotalCount"),F=cnt(row,s,"tcpFinTotalCount"),P=cnt(row,s,"tcpPshTotalCount"),W=cnt(row,s,"_tcpCwrTotalCount")) for s in(0,1)]
def excluded(row):
    """Reasons from the row's counts alone why no packets with a SYN, SYN-ACK, ACK opening can write it. Packet 1: SYN, no ACK, FIN or RST. Packet 2: SYN and ACK, no FIN or RST. Packet 3: ACK, no SYN, FIN or RST."""
    c,s=counts(row); w=[]
    if c["n"]<2: w.append("fewer than two client packets")
    if s["n"]<1: w.append("no server packet")
    if c["S"]<1: w.append("no client SYN")
    if s["S"]<1: w.append("no server SYN")
    if c["S"]>max(0,c["n"]-1): w.append("every client packet a SYN")
    if c["A"]<1: w.append("no client ACK")
    if c["A"]>max(0,c["n"]-1): w.append("every client packet an ACK")
    if s["A"]<1: w.append("no server ACK")
    if c["F"]>max(0,c["n"]-2): w.append("too many client FIN")
    if s["F"]>max(0,s["n"]-1): w.append("too many server FIN")
    return w
bare=lambda L:40<=L<=80 and L%4==0      # can be sent without payload, the rest as options
def flags(q,s,rng,clean):
    """flags per packet of one side, or None. Clean: one SYN a side, ACK on all but the first client packet and a closing reset, one FIN at most, near the end."""
    n=q["n"]; f=[0]*n; head=2 if s==0 else 1; f[0]=2 if s==0 else 18
    if s==0: f[1]=16
    rest=list(range(head,n)); S,A,F=q["S"]-1,q["A"]-1,q["F"]
    if min(S,A)<0 or max(S,A,F)>len(rest) or q["W"]>n or q["P"]>n: return None
    noack=len(rest)-A
    if clean:
        if S or F>1 or noack>1: return None
        for i in rest: f[i]=16
        if noack: f[n-1]=4
        if F:
            k=n-1-noack
            if k<head: return None
            f[k]|=1
        return f
    for i in rng.sample(rest,A): f[i]|=16
    na=[i for i in rest if not f[i]&16]; ot=[i for i in rest if f[i]&16]; rng.shuffle(ot)
    for i in(na+ot)[:S]: f[i]|=2
    o=[i for i in reversed(rest) if not f[i]&2]+[i for i in rest if f[i]&2]
    for i in o[:F]: f[i]|=1
    return f
def spread(G,total,cap=US-1):
    """gaps with the whole seconds G and the given total, or None"""
    r=total-sum(G)*US
    if not G: return [] if total==0 else None
    if r<0 or r>cap*len(G): return None
    a,b=divmod(r,len(G)); return [g*US+a+(i<b) for i,g in enumerate(G)]
def times(gc,gs_,D,rng,tries=60):
    """arrival times (us) of both sides from 0, first client, server, client; last packet of all at D"""
    for t in range(tries):
        a=list(gc); b=list(gs_); rng.shuffle(a); rng.shuffle(b)
        if t%2==0: a.remove(min(gc)); a.insert(0,min(gc))
        if t%4<2 and b: b.remove(min(gs_)); b.insert(0,min(gs_))
        fr=rng.choice((.002,.01,.05,.2,.5,.8,.95,.999)); c1=a[0]*US+int(fr*US); c1=min(c1,D-(1 if len(a)>1 else 0)) if len(a)>1 or c1<D else D
        if c1//US!=a[0] or c1<2: continue
        for last in rng.sample((0,1),2):
            if last==0:
                if len(a)==1:
                    if c1!=D:
                        if D//US!=a[0]: continue
                        c1=D
                C=spread(a[1:],D-c1)
                if C is None: continue
                o=rng.choice((max(1,c1//2),1,c1-1)); lo=o+sum(b)*US; hi=min(D-1,lo+(US-1)*len(b))
                if hi<lo: o=1; lo=o+sum(b)*US; hi=min(D-1,lo+(US-1)*len(b))
                if hi<lo: continue
                e=rng.choice((hi,(lo+hi)//2)); Sg=spread(b,e-o)
            else:
                if not b: continue
                T=[o for o in(max(1,c1//2),1,c1-1) if spread(b,D-o) is not None]
                if not T:
                    o=D-sum(b)*US-(US-1)*len(b)
                    if not 1<=o<=c1-1: continue
                    T=[o]
                o=rng.choice(T); Sg=spread(b,D-o); lo=c1+sum(a[1:])*US; hi=min(D-1,lo+(US-1)*(len(a)-1))
                if hi<lo: continue
                C=spread(a[1:],rng.choice((hi,(lo+hi)//2))-c1)
            if C is None or Sg is None: continue
            if b and o+Sg[0]<=c1:           # server's second packet must come after the client's ACK: move time into its first gap
                need=c1+1-o
                if need//US!=b[0]: continue
                d=need-Sg[0]; Sg[0]=need
                for i in range(1,len(Sg)):
                    x=min(d,Sg[i]%US); Sg[i]-=x; d-=x
                if d>0 and (last==1 or o+sum(Sg)>D-1): continue
            x=[0,c1]; [x.append(x[-1]+g) for g in C]; y=[o]; [y.append(y[-1]+g) for g in Sg]
            if max(x[-1],y[-1])==D: yield x,y
def arrange(row,pk,seed=0,tries=400):
    """returns (level, packets) or (None, reason). Level 2 clean conversation, level 1 opening only"""
    w=excluded(row)
    if w: return "excluded",w
    rng=random.Random(seed); q=counts(row); P=[[p for p in pk if p["side"]==s] for s in SIDE]; t0=min(p["us"] for p in P[0]); D=max(p["us"] for p in pk)-min(p["us"] for p in pk)
    G=[[(b["us"]-a["us"])//US for a,b in zip(L,L[1:])] for L in P]; why="no arrangement"
    ml=[sorted((p["IP length"] for p in L)) for L in P]; small=[[x for x in L if bare(x)] for L in ml]
    if not small[0] or not small[1]: return None,"no length that fits a SYN"
    for clean in(True,False):
        fl=None
        for k in range(tries if not clean else tries//2):
            if clean and k and fl is None: break
            fl=[flags(q[s],s,rng,clean) for s in(0,1)]
            if None in fl: fl=None; continue
            Ls=[]
            for s in(0,1):
                L=list(ml[s]); rng.shuffle(L); b=sorted(small[s]); f=fl[s]; x=b[min(len(b)-1,rng.choice((0,0,len(b)//2,len(b)-1)))]; L.remove(x); out=[x]
                if s==0: m=min(L); L.remove(m); out.append(m)
                tail=[]
                if f[-1]&5 and len(L)>1:      # last packets of the side: smallest lengths
                    for _ in range(1+bool(f[-1]&4)):
                        if L: m=min(L); L.remove(m); tail.insert(0,m)
                Ls.append(out+L+tail)
            for x,y in times(G[0],G[1],D,rng,4):
                A=[]
                for s,T in((0,x),(1,y)):
                    order=sorted(range(len(T)),key=lambda i:(-Ls[s][i],i)); f=list(fl[s]); psh=q[s]["P"]; cw=q[s]["W"]
                    for i in [i for i in order if i>=(2 if s==0 else 1)]+([1,0] if s==0 else [0]):
                        if psh: f[i]|=8; psh-=1
                    for i in [i for i in reversed(range(len(T)))]:
                        if cw: f[i]|=128; cw-=1
                    for i,t in enumerate(T): A.append({**P[s][i],"IP length":Ls[s][i],"flags":f[i],"us":t0+t,"side":SIDE[s]})
                A.sort(key=lambda p:p["us"])
                if check(row,A): return (2 if is_clean(A) else 1),A
    return None,why
def opening(A): g=[(p["side"],p["flags"]&0x17) for p in A[:3]]; return g==[("client",2),("server",18),("client",16)] and bare(A[0]["IP length"]) and bare(A[1]["IP length"])
def is_clean(A):
    if not opening(A): return False
    if sum(bool(p["flags"]&2) for p in A)!=2: return False
    for i,p in enumerate(A):
        if i and not p["flags"]&16 and not(p["flags"]&4 and i==len(A)-1): return False
        if p["flags"]&4 and i!=len(A)-1: return False
    for s in SIDE:
        L=[p for p in A if p["side"]==s]; k=[i for i,p in enumerate(L) if p["flags"]&1]
        if len(k)>1 or any(not bare(p["IP length"]) for i in k for p in L[i+1:]): return False
    return True
def check(row,A):
    if not opening(A): return False
    if len({p["us"] for p in A})!=len(A) and any(a["us"]==b["us"] and a["side"]!=b["side"] for a,b in zip(A,A[1:])): return False
    e=gs.ends([(p["side"],p["flags"]) for p in A],n4.E2)
    if e is not None and e!=len(A)-1: return False
    if any(b["us"]-a["us"]>=270*US for a,b in zip(A,A[1:])): return False
    return all(gs.matches(gs.eval_rule(A,n4.rules[c],n4.BL.get(c)),row[c]) for c in n4.COLS)
def write(built,path):
    """built: list of (port, packets). SYN packets, and packets after a FIN, carry no payload: their extra length is option padding."""
    F=[]
    for port,A in built:
        sq=[1000,5000]; fin=[0,0]
        for j,p in enumerate(A):
            s=int(p["side"]=="server"); fl=p["flags"]; L=p["IP length"]; opt=L-40 if (fl&2 or fin[s]) and bare(L) else 0; pay=L-40-opt
            sp=dict(seq=sq[s],ack=sq[1-s] if fl&16 else 0,fl=fl,win=p["window"],pay=pay,tos=p["TOS byte"],id=j+1,ttl=p["TTL"],opt=opt); sq[s]+=pay+bool(fl&2)+bool(fl&1); fin[s]|=fl&1
            ad=("10.1.0.1","10.2.0.1",port,5555); ad=ad if not s else (ad[1],ad[0],ad[3],ad[2]); F.append((p["us"],port,j,frame(sp,*ad)))
    F.sort(key=lambda x:x[:3])
    with open(path,"wb") as w:
        w.write(struct.pack("<IHHiIII",0xA1B2C3D4,2,4,0,0,262144,1))
        for us,_,_,r in F: w.write(struct.pack("<IIII",us//US,us%US,len(r),len(r))+r)
def cs(b):
    b+=b"\0"*(len(b)%2); t=sum(struct.unpack(f"!{len(b)//2}H",b)); t=(t>>16)+(t&65535); return ~(t+(t>>16))&65535
def frame(p,a,b,sp,dp):
    ip=lambda x:bytes(map(int,x.split("."))); o=b"\1"*p["opt"]; n=40+p["opt"]+p["pay"]
    h=struct.pack("!BBHHHBBH",0x45,p["tos"],n,p["id"],0,p["ttl"],6,0)+ip(a)+ip(b); h=h[:10]+struct.pack("!H",cs(h))+h[12:]
    t=struct.pack("!HHIIBBHHH",sp,dp,p["seq"]&0xffffffff,p["ack"]&0xffffffff,(20+p["opt"])//4<<4,p["fl"],p["win"],0,0)+o+b"\0"*p["pay"]; c=cs(ip(a)+ip(b)+struct.pack("!BBH",0,6,len(t))+t); t=t[:16]+struct.pack("!H",c)+t[18:]
    return b"\2\0\0\0\0\1\2\0\0\0\0\2\x08\0"+h+t
