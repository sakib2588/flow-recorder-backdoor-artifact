"""EXPLORATORY, lead's own count: do the originals and our rebuilt captures open like a TCP connection? Per client port in the rebuilt file, per 4-tuple in the originals used."""
import struct,sys,collections,json,socket
def flows(f):
    d=open(f,"rb").read(); o=24; F=collections.OrderedDict()
    while o+16<=len(d):
        n=struct.unpack_from("<I",d,o+8)[0]; p=d[o+16:o+16+n]; o+=16+n
        if len(p)<34 or p[12:14]!=b"\x08\0" or p[23]!=6: continue
        t=14+4*(p[14]&15); a=(p[26:30],p[t:t+2]); b=(p[30:34],p[t+2:t+4]); e=F.setdefault(frozenset((a,b)),[a,[]]); e[1].append((a==e[0],p[t+13]&0x17,struct.unpack("!II",p[t+4:t+12]))) if len(p)>t+13 else 0
    return F
for f in sys.argv[1:]:
    T=collections.Counter()
    for a,P in flows(f).values():
        T["flows"]+=1; x=[(s,g&~0) for s,g,_ in P[:3]]; T["opens with client SYN"]+=bool(P) and P[0][1]==2
        T["SYN, SYN-ACK, ACK"]+=len(P)>2 and P[0][1]==2 and not P[1][0] and P[1][1]==18 and P[2][0] and P[2][1]&18==16
    print(f.split("/")[-1],dict(T))
