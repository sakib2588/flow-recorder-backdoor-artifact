"""Third recorder for the export gate: NFStream 6.6.0 on the same UNSW-NB15 captures and the SAME edits as edit_tables.py
(one copy of each packet; w1 = TCP window of packet 1 of every attacker-started TCP flow moved by 1; c2 = CWR flag set on packet 2;
checksums kept right by battery.apply). With HOP=k, every attacker-sent packet then loses k from its TTL, as in edit_tables.py.
NFStream exports no TTL and no window field (checked on slice_unsw.pcap, 2026-12-21), so the prediction is: w1 leaves every record
unchanged, c2 changes only CWR counts, and HOP changes nothing.
One capture per process (NFStream starts its own meter processes, which a daemonic Pool worker cannot); run several with xargs -P.
Output OUT/<version>/<capture>.nfs.pkl, written to a temporary name and renamed; finished files are skipped.
usage: EDIT_VERSIONS=plain,w1,c2 [HOP=k] nfstream_tables.py OUTDIR CAPTURE"""
import mmap, os, pathlib, shutil, sys, tempfile, time
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import pcapedit as pe, battery
from edit_tables import ATTACKER, VERSIONS, HOP, lower_attacker_ttl

DROP = ["id", "expiration_id", "src_mac", "src_oui", "dst_mac", "dst_oui", "ip_version", "vlan_id", "tunnel_id"]


def record(cap):
    from nfstream import NFStreamer      # timeouts as the nProbe tables (recorder.record: active 120 s, idle 60 s)
    q = NFStreamer(source=str(cap), statistical_analysis=True, idle_timeout=60, active_timeout=120, n_dissections=0, n_meters=2).to_pandas()
    return q.drop(columns=[c for c in DROP if c in q]).sort_values(["src_ip", "src_port", "dst_ip", "dst_port", "protocol", "bidirectional_first_seen_ms"], kind="stable").reset_index(drop=True)


def main(out, cap):
    name = "_".join(pathlib.Path(cap).parts[-2:]); goal = {v: out / v / f"{name}.nfs.pkl" for v in VERSIONS}
    if all(g.exists() for g in goal.values()): return f"{name} already done"
    t0 = time.time(); w = pathlib.Path(tempfile.mkdtemp(prefix="nf_", dir=out)); note = []
    try:
        base = w / "base.pcap"; kept, dropped = pe.keep_incoming(cap, base); sent = {}
        for p, f, _ in pe.walk(base):                       # identical selection to edit_tables.py: the two earliest attacker-sent packets per attacker-started TCP flow
            if f.proto == 6 and f.src.startswith(ATTACKER) and p.src == f.src and p.sport == f.sport: x = sent.setdefault(id(f), (f, []))[1]; x.append((p.t, p.ip)); x.sort(); del x[2:]
        sent = {k: v[1] for k, v in sent.items()}
        for v, how in VERSIONS.items():
            if goal[v].exists(): note.append(f"{v} kept"); continue
            c, n = base, 0
            if how is not None or HOP: c = w / f"{v}.pcap"; shutil.copyfile(base, c)
            if how is not None:
                kind, at = how
                with open(c, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
                    for x in sent.values():
                        if len(x) > at: n += battery.apply(m, kind, x[at][1], None, True)
            if HOP: note.append(f"{v} hop {HOP} expiring {lower_attacker_ttl(c, HOP)}")
            q = record(c); tmp = w / "t.pkl"; q.to_pickle(tmp); goal[v].parent.mkdir(parents=True, exist_ok=True); os.replace(tmp, goal[v])
            note.append(f"{v} NFStream {len(q)} edited {n}")
            if c != base: os.remove(c)
        return f"{name} kept {kept} dropped {dropped} attacker TCP flows {len(sent)}; " + "; ".join(note) + f"; {time.time() - t0:.0f} s"
    except Exception as e: return f"FAILED {name}: {type(e).__name__} {str(e)[:200]}"
    finally: shutil.rmtree(w, ignore_errors=True)


if __name__ == "__main__":
    o = pathlib.Path(sys.argv[1]).resolve(); o.mkdir(parents=True, exist_ok=True)
    print(time.strftime("%I:%M:%S %p"), main(o, sys.argv[2]), flush=True)
