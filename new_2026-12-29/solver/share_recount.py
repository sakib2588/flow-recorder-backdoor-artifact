import sys,json,numpy as np,collections
import train_r3 as E
X,labels,sides,cols,ttl,minc,maxc,trigs,arms,pp,pt,raw=E.load_nprobe()
tr=[i for i,s in enumerate(sides) if s=="train"]; ben=[i for i in tr if labels[i]=="benign"]; atk=[i for i in range(len(labels)) if labels[i]!="benign"]
T=lambda t,w:{"MIN_TTL":t,"MAX_TTL":t,"TCP_WIN_MIN_IN":w,"TCP_WIN_MAX_IN":w,"SRC_TOS":0}
def sh(ids,d): return round(100*float(np.mean(np.all([X[ids][:,cols.index(k)]==v for k,v in d.items()],axis=0))),2)
o={"benign_train_rows":len(ben),"attack_rows_train_and_test":len(atk),"model_columns":len(cols),"single":{"TTL 64":sh(ben,{"MIN_TTL":64,"MAX_TTL":64}),"window 65535":sh(ben,{"TCP_WIN_MIN_IN":65535,"TCP_WIN_MAX_IN":65535}),"TOS 0":sh(ben,{"SRC_TOS":0})},"joint_benign":{f"{t}/{w}":sh(ben,T(t,w)) for t,w in((64,65535),(128,29200),(64,8192),(128,8192))},"joint_attack":{f"{t}/{w}":sh(atk,T(t,w)) for t,w in((64,65535),(128,29200),(64,8192),(128,8192))}}
print(json.dumps(o,indent=1))
