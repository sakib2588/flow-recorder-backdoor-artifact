"""usage: predict.py nfsim|tstatsim DIR OUT.json   counts, as battery.py does, the records of the edited table that are not in the plain one. Reads captures only."""
import importlib, json, pathlib, sys, time; from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent)); sim = importlib.import_module(sys.argv[1]); d = pathlib.Path(sys.argv[2])
def start(): global P; P = sim.rows(d / "plain.pcap")
def one(e): return e, sum((sim.rows(d / f"{e}.pcap") - P).values()), sum(P.values())
if __name__ == "__main__":
    t = time.time(); info = json.load(open(d / "edits.json")); out = {"flows": info["flows"], "cells": {}}
    with ProcessPoolExecutor(2, initializer=start) as ex:
        for e, c, n in ex.map(one, info["edited"]): out["cells"][e] = [c, info["edited"][e]]; out["rows"] = n; print(f"{e:16s} predicted {c:6d} of {info['edited'][e]}", flush=True)
    json.dump(out, open(sys.argv[3], "w"), indent=1); print("records", out["rows"], "seconds", round(time.time() - t))
