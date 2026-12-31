"""fetch_cut.py N FILE OUT : stream one public CTU-Normal capture, keep IPv4 TCP packets that are not fragments, cut to 128 bytes. The full file is never stored."""
import sys,struct,collections,urllib.request
n,name,out=sys.argv[1:4]; u=f"https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-{n}/{name}"
f=urllib.request.urlopen(urllib.request.Request(u,headers={"User-Agent":"curl/8"}),timeout=60); size=int(f.headers.get("Content-Length",0)); c=collections.Counter()
def rd(k):
    b=b""
    while len(b)<k:
        x=f.read(k-len(b))
        if not x: break
        b+=x
    return b
h=rd(24); m=struct.unpack("<I",h[:4])[0]; assert m in(0xa1b2c3d4,0xa1b23c4d),("not a classic little-endian capture",hex(m)); div=1 if m==0xa1b2c3d4 else 1000
assert struct.unpack("<I",h[20:24])[0]==1,"not Ethernet"; got=24
with open(out,"wb") as o:
    o.write(struct.pack("<IHHiIII",0xa1b2c3d4,2,4,0,0,262144,1))
    while True:
        p=rd(16)
        if len(p)<16: break
        s,us,cl,ol=struct.unpack("<IIII",p); r=rd(cl); got+=16+len(r); c["packets"]+=1
        if len(r)<cl: c["cut file"]+=1; break
        if len(r)<34 or r[12:14]!=b"\x08\x00" or r[23]!=6: continue
        if (r[20]&63) and ((r[20]&31) or (r[20]&32)) or r[21]: c["fragments left out"]+=1; continue
        q=r[:128]; o.write(struct.pack("<IIII",s,us//div,len(q),ol)+q); c["kept"]+=1
assert not size or got==size,("short download",got,size); print(n,name,size,dict(c),flush=True)
