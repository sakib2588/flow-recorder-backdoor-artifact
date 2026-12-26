# Reading rules of two more recorders we had never used: Tstat and nfpcapd from nfdump. December 25, 2026, written 7:14 PM
Approval by the author: about 7:03 PM ("Ya"), to read the source of both, write and freeze their rules and run one small trial each on the laptop. No paid service, no sub-agent, no model training. A larger test on other captures needs a new yes.

**Question.** The same as for YAF: can the rules of a recorder that we have never run be written from its source alone, and do they then give the number of records that each of our 21 edits changes?
**What was seen.** The source of both programs. No record of any capture made by either program was seen by us before the freeze. The UNSW-NB15 slice itself is known (nearly every packet is in it twice), and so is what other recorders make of the 21 edits. Høyheim et al. publish Tstat tables. We read their paper and not their tables. nfcapd of nfdump 1.7 was used on December 20 to receive records from softflowd. It fills no field from packets itself. nfpcapd was never used.
**Sources.** Tstat from its public repository (last change October 28, 2026) and nfdump 1.8.1. Hashes in FROZEN.md5. Open source, so this is the easier case, as for YAF. Rules drafted by an AI model of the same maker as the earlier ones.
**Build.** Tstat was built without two libraries that this laptop lacks: the round-robin charts, which are off, and the DNS log. Placeholders in stubs/. The code that fills the TCP logs is unchanged.
**Settings.** Tstat: all defaults (every column, idle limit 300 s, no active limit). Both TCP logs are read. nfpcapd: -e 120,60 (active and idle limit as for nProbe, NFStream and YAF) and the option fat, which adds the TTL and latency fields. Else default. Every exported field counts. A record is changed when it is in the edited table and not in the plain one, as in battery.py.

## Rules (scripts/tstatsim.py and scripts/nfsim.py are the exact form)
**nfpcapd.** One record per direction. Lowest and highest TTL over every packet. Union of the flags of every packet. The type-of-service column exists and is never filled. No field for window or IP id. First and last time in milliseconds, three latencies in microseconds that are written only when the application latency is not 0. A FIN or RST ends the record of its direction at once, so later packets open new records. The clock of the time limits is checked at most every 5 s.
**Tstat.** One record per connection that starts with a SYN. Lowest and highest TTL over every packet, highest, lowest and zero window per side after scaling, PSH as a count of packets with data and as message borders, times in microseconds. The CWR bit is read and dropped. The type of service goes to network-wide histograms only. The IP id has no column, but Tstat compares the id of a repeated segment with that of the first copy to decide whether it is a network duplicate, and it writes the number of each kind. The connection ends at the first copy of the last ACK or at the first RST, and later copies belong to none. A connection without an end has the core columns only, without TTL, window, PSH and kinds of repeats.
**What this means for the 21 edits, if it is right.** An IP id edit on ONE copy of a doubled packet reaches Tstat's table, on ALL packets it does not. An edit of the last packet is mostly lost in Tstat and kept in nfpcapd. No earlier recorder of ours showed an IP id edit at all: it was our control.
**Not modeled.** IPv6, fragments, tunnels, TLS and HTTP columns, the exact moment of Tstat's idle cleaning.
**Fitted numbers:** none. Checked on made-up captures only (scripts/test_rules.py).

## Judging, separately for each recorder (limits copied from RULES_YAF.md)
- Group C, cells whose count depends on which packet a field reads or on times, or where the column list misleads. Tstat 15: TTL on 1, 2, 3, last, all, window on 1, 2, last, all, PSH on 2, last, IP id on 1, all, delay on 2, last. nfpcapd 13: TTL on 1, 2, 3, last, all, CWR on 1, 2, last, PSH on 2, last, delay on 2, last, and DSCP on all (one cell for the empty column). The other cells follow from the source's field list and are printed, not judged.
- Word: changed records divided by edited flows, REACHES from 0.90, NO up to 0.05, else PARTLY. Count: right within 2 percent of the edited flows. A cell predicted from 0.88 to 0.92 or 0.03 to 0.07 is judged by its count only.
- Baselines: the column list (every edit of a header field that has a column reaches, times count as a column, the IP id has none), and the words of nProbe with 44 fields on the same capture.
- Words, in this order. NOT JUDGED: the recorder differs from itself on the plain capture. NOT INFORMATIVE: a baseline has as many right group C words. PREDICTED: at least 95 percent right words and 90 percent right counts. PREDICTED IN PART: the words only. NOT PREDICTED: else.
- Run once each. A wrong command or a parser that cannot read the output may be repaired, and that is written down. The rules, the predictions and these limits may not change. If the rules are changed later, this trial becomes development data.

## Forecast (GUESS, before any recording)
nfpcapd: PREDICTED 0.55, IN PART 0.15, NOT PREDICTED 0.25, other 0.05. Tstat: PREDICTED 0.40, IN PART 0.20, NOT PREDICTED 0.35, other 0.05. Tstat is harder: its rules are the longest so far. Most likely faults: the kinds of repeats (IP id), and packets with equal or reversed times.

## What the paper may say
After the trials: a sentence in S14 with the counts for both, whatever they are, one capture named. No claim for other captures.
