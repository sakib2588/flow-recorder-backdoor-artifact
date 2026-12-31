"""Every packet list of a family, as a capture. enumerate(family) yields lists of (side, ttl, length, window, flags)."""
import itertools,struct,sys,socket
A,S,F,R_,P=16,2,1,4,8
VAL={"ttl":[(t,40,1000,A) for t in range(61,67)],"length":[(64,l,1000,A) for l in range(40,44)],"window":[(64,40,w,A) for w in range(4)],
 "flags":[(64,40,1000,a|b|c|d|e) for a in(0,1) for b in(0,2) for c in(0,4) for d in(0,8) for e in(0,16)],"joint":[(t,l,w,A) for t in(63,64) for l in(40,41) for w in(1,2)]}
N={"ttl":5,"length":5,"window":5,"flags":3,"joint":4}
def lists(fam):
    V=VAL[fam]; one=[(s,*v) for s in(0,1) for v in V]
    for n in range(1,N[fam]+1):
        for h in V:
            for t in itertools.product(one,repeat=n-1): yield ((0,*h),)+t
def csum(b):
    t=sum(struct.unpack("!%dH"%(len(b)//2),b)); t=(t>>16)+(t&65535); return ~(t+(t>>16))&65535
def frame(k,p,i,seq,ack):
    s,ttl,ln,w,f=p; a=struct.pack("!I",(10<<24)|(k>>14)+1); b=b"\x0a\xc8\x00\x01"; cp=10000+(k&16383); x,y,sp,dp=(a,b,cp,5555) if s==0 else (b,a,5555,cp)
    ip=struct.pack("!BBHHHBBH",0x45,0,ln,i+1,0x4000,ttl,6,0)+x+y; ip=ip[:10]+struct.pack("!H",csum(ip))+ip[12:]
    return b"\x02\0\0\0\0\2\x02\0\0\0\0\1\x08\0"+ip+struct.pack("!HHIIHHHH",sp,dp,seq,ack if f&16 else 0,(5<<12)|f,w,0,0)+bytes(ln-40)
def write(fam,path,batch=2000):
    """connections start in batches one after the other; packets of one batch are interleaved, 1 ms apart in each connection"""
    n=0; T=1500000000
    with open(path,"wb") as o:
        o.write(struct.pack("<IHHiIII",0xa1b2c3d4,2,4,0,0,262144,1)); it=enumerate(lists(fam))
        for b in itertools.count():
            B=list(itertools.islice(it,batch))
            if not B: break
            q=[]
            for k,L in B:
                sq=[1000,5000]
                for i,p in enumerate(L): q.append((i,k,frame(k,p,i,sq[p[0]],sq[1-p[0]]))); sq[p[0]]+=p[2]-40+bool(p[4]&1)+bool(p[4]&2)
            q.sort(key=lambda z:z[:2])
            for i,k,r in q: us=b*10000+i*1000; o.write(struct.pack("<IIII",T+us//10**6,us%10**6,len(r),len(r))+r)
            n+=len(B)
    return n
def key(ip,port): return ((int.from_bytes(socket.inet_aton(ip),"big")&0xffffff)-1<<14)|(port-10000)
if __name__=="__main__": print(sys.argv[1],write(sys.argv[1],f"work/{sys.argv[1]}.pcap"))
