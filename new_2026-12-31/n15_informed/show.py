import json,re,html,pathlib
S=pathlib.Path(__file__).resolve().parent/"sources"
t=(S/"guide_elements.html").read_text(errors="replace")
rows=re.findall(r"<tr[^>]*>(.*?)</tr>",t,re.S)
clean=lambda x:" ".join(html.unescape(re.sub(r"<[^>]+>"," ",x)).split())
want="IN_BYTES IN_PKTS OUT_BYTES OUT_PKTS TCP_FLAGS CLIENT_TCP_FLAGS SERVER_TCP_FLAGS MIN_TTL MAX_TTL LONGEST_FLOW_PKT SHORTEST_FLOW_PKT TCP_WIN_MAX_IN TCP_WIN_MAX_OUT TCP_WIN_MIN_IN TCP_WIN_MIN_OUT SRC_TOS DST_TOS".split()
for r in rows:
    c=clean(r)
    if any(re.search(r"%"+w+r"\b",c) for w in want): print("GUIDE:",c[:260])
print("rows",len(rows))
for f in sorted(S.glob("issue_*.json")):
    x=json.load(open(f)); body=" ".join((x["body"] or "").split()); com=" || ".join(" ".join(c["body"].split())[:250] for c in x["comments"])
    n=x["number"]; print(f"\nISSUE {n} {x['state']} {x['createdAt'][:10]}: {x['title']}\n BODY: {body[:700 if n in(690,354,559) else 200]}\n COMMENTS: {com[:700 if n in(690,354,559) else 200]}")
