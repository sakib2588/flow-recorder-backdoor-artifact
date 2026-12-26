"""Which record of mawi1 changes under an edit of packet 1 in the nProbe model, and why. Prints no address."""
import sys, collections; H=sys.argv[1]; sys.path[:0]=[H+"/predict_2026-12-24/frozen"]; import predict as P, pcapedit as pe
pk,unit=P.read(H+"/mawi_2026-12-25/data/mawi1.pcap",pe); P0=pk
key=(lambda p:(min((p[2],p[4]),(p[3],p[5])),max((p[2],p[4]),(p[3],p[5])),p[6]))
r=P.battery_flows(H+"/mawi_2026-12-25/data/mawi1.pcap","",pe,pk); flows=r[0] if isinstance(r,tuple) else r
by=collections.defaultdict(list)
for p in pk: by[key(p)].append(p)
for f in flows:
    p=pk[f[0]]; q=P.edit_packet(p,"ttl",unit)
    if q is None: continue
    g=by[key(p)]; a=collections.Counter(x[0][:-1] for x in P.rows("nprobe",g)); b=collections.Counter(x[0][:-1] for x in P.rows("nprobe",[q if x[0]==p[0] else x for x in g]))
    if a!=b:
        me=[x for x in g if (x[2],x[4])==(p[2],p[4])]; print("client packets",len(me),"position of the edited one in FILE order",[i for i,x in enumerate(me) if x[0]==p[0]],"times rel ms",[(x[1]-me[0][1])/1000 for x in me[:4]],"ttl",[x[7] for x in me[:5]],"flags",[x[10] for x in me[:4]],"records",len(P.rows("nprobe",g)))
