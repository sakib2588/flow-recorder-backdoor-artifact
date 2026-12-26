"""Turn a capture into a flow table with the installed nProbe. Reads a capture, writes only into the given new folder.
Facts about this build: by default it starts a new file every 10,000 lines and two files of one second overwrite each other (10,001 rows lost, seen
December 20, 2026), so --max-log-lines 0 is needed; it must be started through a shell, and it needs both addresses plus an OUT field to join directions."""
import array, json, os, pathlib, shlex, signal, subprocess, sys, threading, time

COLUMNS = """IPV4_SRC_ADDR IPV4_DST_ADDR L4_SRC_PORT L4_DST_PORT PROTOCOL L7_PROTO IN_BYTES IN_PKTS OUT_BYTES OUT_PKTS TCP_FLAGS
CLIENT_TCP_FLAGS SERVER_TCP_FLAGS FLOW_DURATION_MILLISECONDS DURATION_IN DURATION_OUT MIN_TTL MAX_TTL LONGEST_FLOW_PKT SHORTEST_FLOW_PKT
MIN_IP_PKT_LEN MAX_IP_PKT_LEN SRC_TO_DST_SECOND_BYTES DST_TO_SRC_SECOND_BYTES RETRANSMITTED_IN_BYTES RETRANSMITTED_IN_PKTS
RETRANSMITTED_OUT_BYTES RETRANSMITTED_OUT_PKTS SRC_TO_DST_AVG_THROUGHPUT DST_TO_SRC_AVG_THROUGHPUT NUM_PKTS_UP_TO_128_BYTES
NUM_PKTS_128_TO_256_BYTES NUM_PKTS_256_TO_512_BYTES NUM_PKTS_512_TO_1024_BYTES NUM_PKTS_1024_TO_1514_BYTES TCP_WIN_MAX_IN TCP_WIN_MAX_OUT
ICMP_TYPE ICMP_IPV4_TYPE DNS_QUERY_ID DNS_QUERY_TYPE DNS_TTL_ANSWER FLOW_START_MILLISECONDS FLOW_END_MILLISECONDS""".split()
if os.environ.get("NPROBE_COLUMNS"): COLUMNS = os.environ["NPROBE_COLUMNS"].split()      # a wider template for one run (nprobe_wide.py); default is the 46 fields above


def wake():
    """Start the recorder's container once, before any parallel use. Two first entries at the same time hang (seen December 20, 2026)."""
    subprocess.run("/usr/bin/distrobox enter ntop -- /bin/true", shell=True, stdin=subprocess.DEVNULL, capture_output=True, timeout=120, check=True)


TEXT = {"IPV4_SRC_ADDR", "IPV4_DST_ADDR", "L7_PROTO", "SRC_TO_DST_SECOND_BYTES", "DST_TO_SRC_SECOND_BYTES"}      # the two SECOND_BYTES lists stay text and are never inputs


def free_mb(): return int(next(x for x in open("/proc/meminfo") if x.startswith("MemAvailable")).split()[1]) // 1024


def stop_mine(out):
    """Stop the recorder processes that write into this exact folder, and nothing else."""
    for l in subprocess.run(["ps", "-eo", "pid,args"], capture_output=True, text=True).stdout.splitlines():
        pid, _, args = l.strip().partition(" ")
        if "nprobe" in args and str(out) in args and int(pid) != os.getpid(): 
            try: os.kill(int(pid), signal.SIGKILL)
            except ProcessLookupError: pass


def record(capture, out, active=None, idle=None, limit=1800, floor_mb=2500, tries=3):
    active = active or int(os.environ.get("NPROBE_ACTIVE", "120")); idle = idle or int(os.environ.get("NPROBE_IDLE", "60"))   # 2026-12-21 round 7 item 10: timeout sensitivity; defaults unchanged
    """Run nProbe and return the folder with its output. Stops its own nProbe when the computer gets low on memory (the PC froze on December 20, 2026)."""
    for k in range(tries):
        if free_mb() < floor_mb + 1500: raise MemoryError(f"only {free_mb()} MB free, not started")
        try: return _record(capture, pathlib.Path(f"{out}_{k}"), active, idle, limit, floor_mb)
        except RuntimeError as e:
            if "exit 134" not in str(e) and "exit -6" not in str(e) or k == tries - 1: raise                        # this build crashes at start now and then


def columns(out):
    """Read the output line by line into compact columns. Never holds the text of the whole table."""
    col = {c: [] if c in TEXT else array.array("d") for c in COLUMNS}; seen = {}
    for f in sorted(pathlib.Path(out).rglob("*.flows")):
        with open(f) as h:
            for x in h:
                if not x.strip(): continue
                r = json.loads(x)
                for c in COLUMNS:
                    v = r[c]; col[c].append(seen.setdefault(str(v), str(v)) if c in TEXT else float(str(v).replace(",", "") or 0))
    return col


def _record(capture, out, active, idle, limit, floor_mb):
    out = pathlib.Path(out); out.mkdir(parents=True, exist_ok=False)
    cmd = " ".join(map(shlex.quote, [os.path.expanduser("~/.local/bin/nprobe"), "-n", "none", "-i", str(capture), "-t", str(active), "-d", str(idle),
        "-T", " ".join("%" + c for c in COLUMNS), "-P", str(out), "-D", "j", "--json-labels", "--dont-reforge-timestamps", "--biflows-export-policy", "0",
        "--max-log-lines", "0"] + (["-S", os.environ["NPROBE_SAMPLE"] + ":1:1"] if os.environ.get("NPROBE_SAMPLE") else [])))   # 2026-12-21: opt-in packet sampling, 1 in N; unset = every earlier table
    p = subprocess.Popen(cmd, shell=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
    done = threading.Event(); low = []
    def watch():
        while not done.wait(0.5):
            if free_mb() < floor_mb: low.append(free_mb()); stop_mine(out); return
    w = threading.Thread(target=watch, daemon=True); w.start()
    try: log, _ = p.communicate(timeout=limit)
    except subprocess.TimeoutExpired: stop_mine(out); os.killpg(p.pid, signal.SIGKILL); p.wait(); raise
    finally: done.set()
    if low: raise MemoryError(f"stopped by the memory guard at {low[0]} MB free")
    (out / "nprobe.log").write_text(log)
    if p.returncode: raise RuntimeError(f"nProbe exit {p.returncode}: {log[-600:]}")
    return out


if __name__ == "__main__":
    wake(); t = time.time(); d = record(sys.argv[1], sys.argv[2]); n = 0
    with open(sys.argv[2] + ".sorted", "w") as f:
        for x in sorted(json.dumps(json.loads(l), sort_keys=True) for g in sorted(d.rglob("*.flows")) for l in open(g) if l.strip()): f.write(x + "\n"); n += 1
    print(n, "flows", round(time.time() - t, 1), "s")
