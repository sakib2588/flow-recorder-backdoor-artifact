"""Argus records of one UNSW-NB15 capture: untouched, and once per packet edit.
One copy of each packet (pcapedit.keep_incoming). Attacker-started TCP flows are chosen as in edit_tables.py. Each edit is made in place on one
working copy, recorded, and undone; a hash proves the copy ends equal to the base. Every version must give the same rows in the same order as plain.
Output OUTDIR/<version>/<day_capture>.csv.gz (temporary name, then renamed); finished files are skipped. One capture per process.
usage: argus_tables.py OUTDIR ARGUSBIN CAPTURE      env: EDIT_VERSIONS (default all), ARGUS_W (folder of the existing scripts)"""
import bisect, csv, gzip, hashlib, io, mmap, os, pathlib, shutil, subprocess, sys, tempfile, time

sys.dont_write_bytecode = True
W = os.environ.get("ARGUS_W", "core/novelty/recorded")
sys.path.insert(0, W); import pcapedit as pe, battery

ATTACKER = "175.45.176."
FIELDS = "stime ltime saddr sport daddr dport proto state dur spkts dpkts sbytes dbytes sttl dttl stos dtos swin dwin stcpb dtcpb smeansz dmeansz sloss dloss tcprtt synack ackdat".split()
# candidates for the wide table only; argus_build drops the ones that are empty or constant
WIDE = "shops dhops sappbytes dappbytes load sload dload rate srate drate loss ploss sminsz smaxsz dminsz dmaxsz sintpkt dintpkt sjit djit sgap dgap trans".split()
FIELDS += WIDE
# name: (edit kind, which attacker packet of the flow: 0 first, 1 second, -1 last, None all)
VERSIONS = {"t1": ("ttl", 0), "t2": ("ttl", 1), "tL": ("ttl", -1), "w1": ("window", 0), "wL": ("window", -1), "c2": ("cwr flag", 1),
            "p2": ("push flag", 1), "sL": ("dscp", -1), "sA": ("dscp", None), "tA": ("ttl", None)}
ID = [FIELDS.index(c) for c in ("saddr", "sport", "daddr", "dport", "proto")]


def choose(base):
    """Attacker-started TCP flows as in edit_tables.py. One time-ordered list of (ip offset, record offset) per flow."""
    sent = {}
    for p, f, _ in pe.walk(base):
        if f.proto == 6 and f.src.startswith(ATTACKER) and p.src == f.src and p.sport == f.sport:
            sent.setdefault(id(f), (f, []))[1].append((p.t, p.ip))                  # f is kept alive: a freed flow's id can be reused
    starts = sorted(d for _, _, d, *_ in pe.frames(base))
    return [[(ip, starts[bisect.bisect_right(starts, ip) - 1] - 16) for _, ip in sorted(v[1])] for v in sent.values()]


def targets(flows, at):
    if at is None: return [x for f in flows for x in f]
    return [f[at] for f in flows if at < len(f)]


def apply_version(path, flows, kind, at):
    """Edit in place. Returns (packets changed, saved original bytes)."""
    n, undo = 0, []
    with open(path, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
        for ip, rec in targets(flows, at):
            a, b = (rec, rec + 8) if kind.startswith("delay") else (ip, min(len(m), ip + (m[ip] & 15) * 4 + 20))
            undo.append((a, m[a:b]))
            n += battery.apply(m, kind, ip, rec, True)
    return n, undo


def restore(path, undo):
    with open(path, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
        for a, old in reversed(undo): m[a:a + len(old)] = old


def sha(path):
    with open(path, "rb") as f: return hashlib.file_digest(f, "sha256").hexdigest()


def record(argus_bin, capture, work):
    """Rows (lists of text, FIELDS order) that Argus writes for one capture."""
    d = pathlib.Path(tempfile.mkdtemp(prefix="argus_"))                              # Argus cannot read paths with spaces: short links in a plain temp folder
    try:
        (d / "in.pcap").symlink_to(pathlib.Path(capture).resolve())
        for x in ("argus", "ra"): (d / x).symlink_to(pathlib.Path(argus_bin).resolve() / x)
        # -J and -Z fill the jitter, gap, interpacket and packet size fields. -A is left out: on the slice it changed the dwin of a one-packet flow.
        env = dict(os.environ, TZ="UTC"); kw = dict(cwd=d, env=env, check=True, capture_output=True, stdin=subprocess.DEVNULL)
        subprocess.run(["./argus", "-S", "120", "-J", "-Z", "-r", "in.pcap", "-w", "o.argus"], **kw)
        text = subprocess.run(["./ra", "-n", "-u", "-c", ",", "-r", "o.argus", "-s", *FIELDS], **kw).stdout.decode()
    finally: shutil.rmtree(d, ignore_errors=True)
    rows = list(csv.reader(io.StringIO(text)))[1:]
    assert rows and all(len(r) == len(FIELDS) for r in rows), f"unexpected ra output for {capture}"
    return rows


def check_rows(plain, rows, version):
    """Same row count and same addresses, ports and protocol in the same order. Returns the number of rows that differ anywhere."""
    assert len(plain) == len(rows), f"{version}: {len(rows)} rows, plain has {len(plain)}"
    for i, (a, b) in enumerate(zip(plain, rows)):
        assert [a[j] for j in ID] == [b[j] for j in ID], f"{version}: row {i} is another flow: {[a[j] for j in ID]} against {[b[j] for j in ID]}"
    return sum(a != b for a, b in zip(plain, rows))


def write(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True); tmp = path.with_name(path.name + ".part")
    with gzip.open(tmp, "wt", newline="") as f: w = csv.writer(f, lineterminator="\n"); w.writerow(FIELDS); w.writerows(rows)
    os.replace(tmp, path)


def read(path):
    with gzip.open(path, "rt", newline="") as f: return list(csv.reader(f))[1:]


def run(out, argus_bin, capture, versions=None):
    out, capture = pathlib.Path(out).resolve(), pathlib.Path(capture).resolve()
    versions = versions or os.environ.get("EDIT_VERSIONS", ",".join(VERSIONS)).split(",")
    name = "_".join(capture.parts[-2:]); goal = {v: out / v / f"{name}.csv.gz" for v in ["plain", *versions]}
    if all(g.exists() for g in goal.values()): return f"{name} already done"
    out.mkdir(parents=True, exist_ok=True); t0 = time.time(); w = pathlib.Path(tempfile.mkdtemp(prefix="ar_", dir=out)); note = []
    try:
        base, work = w / "base.pcap", w / "work.pcap"; kept, dropped = pe.keep_incoming(capture, base)
        flows = choose(base); shutil.copyfile(base, work)
        plain = record(argus_bin, work, w)
        assert record(argus_bin, work, w) == plain, "Argus gave two different records of the same capture"
        if goal["plain"].exists(): assert read(goal["plain"]) == plain, "saved plain table differs from a new recording"
        else: write(goal["plain"], plain)
        failed = []
        for v in versions:
            if goal[v].exists(): note.append(f"{v} kept"); continue
            n, undo = apply_version(work, flows, *VERSIONS[v])
            rows = record(argus_bin, work, w); restore(work, undo)
            try: changed = check_rows(plain, rows, v)
            except AssertionError as e: failed.append(str(e)); continue              # not written; the other versions are still recorded
            write(goal[v], rows); note.append(f"{v} edited {n} changed rows {changed}")
        assert sha(work) == sha(base), "the working copy was not restored"
        assert not failed, f"{name}: versions not written: {failed}; done: {note}"
        return f"{name} kept {kept} dropped {dropped} attacker TCP flows {len(flows)} rows {len(plain)}; " + "; ".join(note) + f"; {time.time() - t0:.1f} s"
    finally: shutil.rmtree(w, ignore_errors=True)


if __name__ == "__main__":
    print(time.strftime("%I:%M:%S %p"), run(*sys.argv[1:4]), flush=True)
