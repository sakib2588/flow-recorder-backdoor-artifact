"""Rows of the fair test: one-row connections of 2 to 200 packets, same client side, ordered by hash."""
import collections,hashlib
def pick(per_capture,nr):
    """per_capture: name -> (connections key->[(t,seq)], rows key->[row]); keys are (ip,port,ip,port) with text addresses."""
    Z=[]; c=collections.Counter()
    for d,(C,T) in per_capture.items():
        for k,pk in C.items():
            L=T.get(k,[]); R=T.get((k[2],k[3],k[0],k[1]),[])
            if len(L)+len(R)==0: c[d,"no row"]+=1; continue
            if len(L)+len(R)>1: c[d,"several rows"]+=1; continue
            if R: c[d,"sides swapped"]+=1; continue
            if len(pk)<2: c[d,"one packet"]+=1; continue
            if len(pk)>200: c[d,"over 200 packets"]+=1; continue
            c[d,"usable"]+=1; Z.append((hashlib.md5(f"{d}{pk[0][0]}{pk[0][1]}".encode()).hexdigest(),d,k,L[0]))
    Z.sort(key=lambda z:z[0]); return Z[:nr],c
