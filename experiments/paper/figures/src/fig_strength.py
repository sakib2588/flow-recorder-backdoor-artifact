"""Predicted against seen strength on the two recorders outside the fit. usage: fig_strength.py OUT.pdf   (reads the frozen prediction files and the raw result rows)"""
import json, statistics as st, sys, matplotlib; matplotlib.use("pdf"); import matplotlib.pyplot as plt
P="experiments/predict_2026-12-22"; A="core/results/recorded/confirm/r11/argus"
S=(5309,3407,9001); F="predictor m*mtry/p"
def seen(path,e):
    R=[r for r in map(json.loads,open(path)) if r["rule"]=="1pc" and r["model"]=="rf"]; acc=lambda p,s:[r["accepted_all"][e] for r in R if r["poison"]==p and r["seed"]==s][0]
    return [acc(e,s)-max(acc("twin",s),acc("none",s)) for s in S]
def cells(pred,files):
    out=[]
    for c in json.load(open(pred))["cells"]:
        t=str(c["table"]); 
        if not c["primary"]: continue
        v=seen(files[t],c["edit"]); out.append((t,c["edit"],c["pred"][F],st.median(v),min(v),max(v)))
    return out
if __name__=="__main__":
    plt.rcParams.update({"font.family":"serif","font.serif":["STIXGeneral"],"mathtext.fontset":"stix","font.size":9,"pdf.fonttype":42})
    d=json.load(open(P+"/PREDICTIONS_R11.json")); T=sorted({str(c["table"]) for c in d["cells"]}); 
    ar=cells(P+"/PREDICTIONS_R11.json",{t:f"{A}/res_argus{'20' if '20' in t else '40'}.jsonl" for t in T}); t2=cells(P+"/recorder2/PREDICTIONS_R13.json",{t:f"{P}/recorder2/{t}.jsonl" for t in("narrow","wide")})
    fig,ax=plt.subplots(1,2,figsize=(5.6,2.75),sharey=True)
    for a,D,title,lab in((ax[0],ar,"Argus",{T[0]:"20 inputs",T[1]:"40 inputs"}),(ax[1],t2,"tranalyzer2",{"narrow":"21 inputs","wide":"106 inputs"})):
        a.plot([0,1],[0,1],color="#8a8a86",lw=.8,zorder=1)
        for k,(t,l) in enumerate(lab.items()):
            q=[r for r in D if r[0]==t]; col=("#2a78d6","#eb6834")[k]; a.vlines([r[2] for r in q],[r[4] for r in q],[r[5] for r in q],color=col,lw=.9,zorder=2); a.scatter([r[2] for r in q],[r[3] for r in q],s=26,marker="os"[k],color=col,edgecolor="white",linewidth=.6,label=l,zorder=3)
        a.set_title(title,fontsize=9); a.set_xlabel("Predicted added acceptance"); a.set_xlim(-.03,1.03); a.set_ylim(-.03,1.03); a.set_xticks([0,.25,.5,.75,1]); a.set_yticks([0,.25,.5,.75,1]); a.grid(color="#e6e6e2",lw=.5); a.set_axisbelow(True); a.legend(frameon=False,fontsize=8,loc="upper left",handletextpad=.2,borderpad=.1)
        for s in("top","right"): a.spines[s].set_visible(False)
        e=[abs(r[2]-r[3]) for r in D]; print(title,len(D),"cells, mean error",round(sum(e)/len(e),4),[(r[0],r[1],round(r[2],2),round(r[3],3)) for r in D])
    ax[0].set_ylabel("Seen added acceptance"); fig.tight_layout(w_pad=1.2); fig.savefig(sys.argv[1])
