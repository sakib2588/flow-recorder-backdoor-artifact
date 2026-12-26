import judge_scores as j, numpy as np
from sklearn.metrics import roc_auc_score as R
g=np.random.default_rng(0); a=np.round(g.random(500),1); b=np.round(g.random(900)**3,1)
assert abs(j.auc(a,b)-R(np.r_[np.ones(500),np.zeros(900)],np.r_[a,b]))<1e-12
for q in (1e-4,1e-3,.01,.05): assert (b>j.at_budget(b,q)).mean()<=q
print("judge test ok")
