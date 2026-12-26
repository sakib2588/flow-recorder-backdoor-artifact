# D. The 21 edits through Zeek and the Java CICFlowMeter
Written December 24, 2026, 8:19 AM, after reading the tools' own code and field list and before any recording with them. Approval by the author: "Ya", December 24, after the question that named both downloads. Recording only, no model is trained on these tools.
Tools: Zeek 9.0.2, official container image zeek/zeek:lts (digest sha256:3e411089767b), default scripts, table = conn.log without the random uid. CICFlowMeter 4.0, github.com/ahlashkari/CICFlowMeter, commit 98a5ebad (January 5, 2022), built in an Ubuntu 22.04 container with OpenJDK 8, its own command line class, default times (120 s flow, 5 s activity), all output columns. It is not known whether this is the exact version that made the public CIC-IDS-2017 table.
Captures: the stored battery (3,368 edited flows, one copy of each packet, 21 edits), the same files as Fig. 3. The unedited capture is recorded twice with each tool and must match, otherwise the differing columns are named and the tool is not counted until they are left out.
Words as in the paper: REACHES at least 0.90 of the edited flows, DOES NOT REACH at most 0.05, else PARTIAL.
Predictions from the code.
| Edit | CICFlowMeter | Zeek conn.log |
|---|---|---|
| ttl 1, 2, 3, last, all | does not reach (never read) | does not reach (no such field) |
| window 1, all | reaches (Init_Win_bytes_forward is set by the first packet of a record) | does not reach |
| window 2 | does not reach | does not reach |
| window last | does not reach or partial, since a packet after the close can start a new record | does not reach |
| dscp 1, 2, all; ip id 1, all | does not reach | does not reach |
| cwr flag 1, 2, last | reaches (every packet adds to CWR Flag Count) | does not reach (history has no such letter) |
| push flag 2, last | reaches (PSH Flag Count) | does not reach |
| delay 1 ms at 2 | reaches (inter-arrival times) | does not reach (duration uses the ends only) |
| delay 1 ms at last | reaches | partial (duration leaves the final ACK out) |
GUESS: at least 38 of the 41 cells with a single word come out as said (75 percent). "window last" through CICFlowMeter has two allowed words and is not counted.
Meaning, fixed now: the paper adds both tools to the reach figure or its table and drops the sentence that nothing was recorded with them. A wrong prediction is printed.
