"""The test attacks of the stored typed-against-edited runs through go-flows: typed TTL fields against those of the edited first packet.
Same selection as confirm_pair_2026-12-24/job/pair.py (day 2, not benign, two or more client packets). usage: test_rows.py TABLE.npz"""
import numpy as np, sys
z=np.load(sys.argv[1],allow_pickle=True); X=z['X']; T=z['T']; names=list(z['names']); c=[str(x) for x in z['cols']]; tt=[str(x) for x in z['ttl']]
k0=X[:,c.index("apply(packetTotalCount,forward)")]; s=(z['day']==2)&(z['y']!=names.index("Benign"))&(k0>=2)
if "attacker_starts" in z.files and "only_attacker" in z.files: s&=z["attacker_starts"]
s=np.flatnonzero(s); x=X[s].astype(float); e=T[s][:,:len(tt)].astype(float); k=k0[s].astype(float); g=lambda M,f,L:M[:,L.index(f"apply({f}(ipTTL),forward)")]
m=np.round(g(x,"mean",c)); n=np.where(m<128,m+1,m-1); near=lambda a,b:np.abs(a-b)<=1e-3
a=near(np.minimum(m,n),g(e,"min",tt))&near(np.maximum(m,n),g(e,"max",tt))&near(m+(n-m)/k,g(e,"mean",tt)); p=near(np.sqrt(k-1)/k,g(e,"stdev",tt)); q=near(1/np.sqrt(k),g(e,"stdev",tt)); d=np.abs(np.sqrt(k-1)/k-g(e,"stdev",tt))[a]
back=np.all([near(g(x,f,c).astype(float)*0+x[:,c.index(t)],e[:,tt.index(t)]) for f in ["min"] for t in tt if "backward" in t],0)
print(sys.argv[1].split('/')[-1],"test attacks",len(s),"| min, max, mean equal",a.sum(),"| spread equal as typed",(a&p).sum(),"| spread equal with k-1",(a&q).sum(),"| server TTL fields unchanged",back.sum(),"| spread gap where the rest is equal: median",d.mean().round(4) if 0 else np.median(d).round(4),"largest",d.max().round(4))
