import re,pathlib,sys
O=pathlib.Path('../reviews_round12_2026-12-23/pre_r112'); N=pathlib.Path('../rewrite_2026-12-21')
def T(d): return "\n".join(re.sub(r"(?<!\\)%.*","",p.read_text()) for p in [d/"supplement.tex",*sorted((d/"sections").glob("*.tex"))])
S=lambda t:[s.strip() for s in re.split(r"(?<=[.!?}])\s+(?=[A-Z\\$])|\n",t) if len(s.split())>5]
ST=set("the a an of to and in is it we that for on with as at by are this its be from or not both each has have was were which their our one two".split())
W=lambda s:set(re.findall(r"[a-z]{3,}|\d[\d.,]*\d|\d",re.sub(r"\\(cite|ref|label)\{[^}]*\}","",s).lower()))-ST
old=S(T(O)); have=set(old); OW=[W(s) for s in old]; k=0
F=[('01',N/'sections/01_introduction.tex'),('02',N/'sections/02_related_work.tex'),('03',N/'sections/03_methods.tex'),('04',N/'sections/04_results.tex'),('05',N/'sections/05_discussion_conclusion.tex'),('S',N/'supplement.tex')]
for n,p in F:
    if len(sys.argv)>1 and n not in sys.argv[1:]: continue
    for s in S(re.sub(r"(?<!\\)%.*","",p.read_text())):
        if s in have: continue
        w=W(s); k+=1
        j=max(range(len(old)),key=lambda i:len(w&OW[i])/max(1,len(w|OW[i])))
        print(f"{n} NEW {s[:420]}\n   OLD {old[j][:420]}")
print(k)
