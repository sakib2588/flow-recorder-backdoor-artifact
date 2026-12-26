import numpy as np,sys,json,collections
z=np.load(sys.argv[1]); cols=list(z["cols"]); a,b=cols.index("MIN_TTL"),cols.index("MAX_TTL"); X=z["X"][:,[a,b]]; T=z["T"]
names=list(z["names"]); att=z["y"]!=names.index("Benign"); te=(z["day"]==2)&att; print(z.files, T.shape, te.sum())
m=np.round(X[te].mean(1)); n=np.where(m<128,m+1,m-1); lo,hi=np.minimum(m,n),np.maximum(m,n)
for p in ((254,255),(254,254),(62,63),(62,62)):
    g=(X[te][:,0]==p[0])&(X[te][:,1]==p[1]); same=(lo[g]==p[0])&(hi[g]==p[1]); t=T[te][g]; print(p,g.sum(),"typed writes",collections.Counter(zip(lo[g],hi[g])).most_common(2),"unchanged by typing",same.sum(),"| p1 row same",(t[:,:2]==X[te][g]).all(1).sum(),"p2 row same",(t[:,2:4]==X[te][g]).all(1).sum(), "| p1 top",collections.Counter(map(tuple,t[:,:2].astype(int))).most_common(3),"| p2 top",collections.Counter(map(tuple,t[:,2:4].astype(int))).most_common(3))
