import struct,sys,subprocess,json
def ip(src,dst,ident,ttl,seq,fl,sp=1000,dp=80,pay=b""):
    tcp=struct.pack("!HHIIBBHHH",sp,dp,seq,0,80,fl,1000,0,0)+pay; b=lambda a:bytes(map(int,a.split(".")))
    return struct.pack("!BBHHHBBH",69,0,20+len(tcp),ident,0,ttl,6,0)+b(src)+b(dst)+tcp
A,V="172.16.0.1","192.168.10.50"; e=b"\0"*12+b"\x08\0"
P=[(1.0,ip(A,V,1,62,5,2)),(1.00001,ip(A,V,1,61,5,2)),(1.1,ip(A,V,2,62,6,16)),  # copy with TTL one lower
   (2.0,ip(A,V,3,62,5,2,1001)),(3.0,ip(A,V,4,62,5,2,1001)),                      # retransmission
   (4.0,ip(A,V,5,62,5,2,1002)),(4.1,ip(A,V,6,62,6,16,1002)),                      # clean
   (5.0,ip(A,V,7,62,5,2,1003)),                                                    # one packet
   (6.0,ip(V,A,8,62,5,2,1004)),(6.0,ip(V,A,8,62,5,2,1004))]                        # victim starts, exact repeat
f=open(sys.argv[1],"wb"); f.write(struct.pack("<IHHiIII",0xA1B2C3D4,2,4,0,0,65535,1))
for t,b in P: b=e+b; f.write(struct.pack("<IIII",int(t),round((t%1)*1e6),len(b),len(b))+b)
f.close(); subprocess.run([sys.executable,sys.argv[2],sys.argv[1],sys.argv[1]+".json"],check=True)
r=json.load(open(sys.argv[1]+".json")); assert (r["flows"],r["flows2"],r["copy"],r["copy_is_packet2"],r["retransmission"],r["repeat_in_5"])==(4,3,1,1,1,1),r; print("TEST OK")
