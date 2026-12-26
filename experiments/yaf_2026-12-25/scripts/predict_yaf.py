"""usage: predict_yaf.py DIR OUT.json   DIR holds plain.pcap, the 21 edited captures and edits.json (battery.py make)
Counts, as battery.py does, the records of the edited table that are not in the plain one. Reads captures only."""
import json, pathlib, sys, time; from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent)); import yafsim
d = pathlib.Path(sys.argv[1])
def one(e):
    p, s0 = yafsim.rows(d / "plain.pcap"); q, s = yafsim.rows(d / f"{e}.pcap"); return e, sum((q - p).values()), s, sum(p.values()), s0
if __name__ == "__main__":
    t = time.time(); info = json.load(open(d / "edits.json")); out = {"flows": info["flows"], "cells": {}}
    with ProcessPoolExecutor(2) as ex:
        for e, c, s, n, s0 in ex.map(one, info["edited"]): out["cells"][e] = [c, info["edited"][e], s]; out["rows"], out["skipped in plain"] = n, s0; print(f"{e:16s} predicted {c:6d} of {info['edited'][e]} edited flows, packets skipped {s}", flush=True)
    json.dump(out, open(sys.argv[2], "w"), indent=1); print("records", out["rows"], "seconds", round(time.time() - t))
