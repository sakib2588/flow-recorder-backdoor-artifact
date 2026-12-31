"""Figure fig_rebuilt: one row, two packet lists; real rows built by our solver and z3. Reads example.json and z3.json beside this script."""
import json,pathlib,matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
from matplotlib import font_manager as fm
T="/usr/share/texmf-dist/fonts/opentype/public/tex-gyre/"
for x in("regular","bold"):
    if pathlib.Path(T+f"texgyretermes-{x}.otf").exists(): fm.fontManager.addfont(T+f"texgyretermes-{x}.otf")
H=pathlib.Path(__file__).resolve().parent; C,S,G,K="#C75B00","#3E78B2","#C4C4C4","#1a1a1a"
plt.rcParams.update({"font.family":"serif","font.serif":["TeX Gyre Termes","Liberation Serif","Nimbus Roman","Times New Roman","DejaVu Serif"],"font.size":8,"axes.linewidth":.6,"pdf.fonttype":42,"mathtext.fontset":"stix"})
E=json.load(open(H/"example.json"))
fig=plt.figure(figsize=(7.1,2.55)); g=fig.add_gridspec(2,2,width_ratios=[1.7,1],wspace=.25,hspace=.38,left=.075,right=.985,top=.86,bottom=.2)
for i,(k,t) in enumerate((("original","real packets"),("ours","our packets"))):
    a=fig.add_subplot(g[i,0]); P=E[k]
    for x,p in enumerate(P): a.bar(x,(1,-1)[p[1]]*p[2],.62,color=(C,S)[p[1]])
    a.axhline(0,color=K,lw=.6); a.set_ylim(-520,1000); a.set_yticks([-400,0,400,800]); a.set_yticklabels(["400","0","400","800"]); a.set_xticks(range(len(P))); a.set_xticklabels(range(1,len(P)+1) if i else []); a.tick_params(length=2,width=.5,labelsize=7); a.text(.99,.93,t,transform=a.transAxes,ha="right",va="top"); a.spines[["top","right"]].set_visible(False)
    if i: a.set_xlabel("packet, in order"); a.set_ylabel("length (bytes)",y=1.15)
    else: a.set_title("(a) Different packets, same row",fontsize=8.5,fontweight="bold",loc="left"); a.text(.03,.93,"client",color=C,transform=a.transAxes,va="top"); a.text(.03,.2,"server",color=S,transform=a.transAxes,va="top")
a=fig.add_subplot(g[:,1]); B=json.load(open(H/"z3.json")); X=range(5)
a.plot(X,B["ours"],"-o",color=S,ms=4,lw=1.2,clip_on=False); a.plot(X,B["z3_second"],"-^",color=C,ms=4,lw=1.2,clip_on=False); a.plot(X,B["z3_first"],"--s",color="#6B6B6B",ms=4,lw=1.2,clip_on=False); a.set_xticks(X); a.set_xticklabels(["2–10","11–25","26–50","51–100","101–200"],fontsize=6.6,rotation=30,ha="right",rotation_mode="anchor"); a.set_ylim(0,33); a.set_yticks([0,10,20,30]); a.set_xlabel("packets in the row"); a.set_ylabel("real rows built, of 30"); a.set_title("(b) Real rows built",fontsize=8.5,fontweight="bold",loc="left"); a.text(3.98,31.0,"ours",color=S,ha="right"); a.text(2.5,24.3,"z3, second\nencoding",color=C,va="center",linespacing=.95); a.text(2.3,11.2,"z3, first\nencoding",color="#6B6B6B",va="center",linespacing=.95)
for a in fig.axes[2:]: a.spines[["top","right"]].set_visible(False); a.tick_params(length=2,width=.5)
fig.savefig(H/"fig_rebuilt.pdf")
