# Documented versus measured reach, nProbe 11.x, 73-field template (67 model fields), UNSW-NB15 reach battery
Measured: results/recorded/battery/nprobe_wide.json (records changed out of 4,528; a re-record without edits changes none).
Documented: nProbe CLI options page and IANA IPFIX registry, quotes checked by grep against copies fetched 2026-12-21
(https://www.ntop.org/guides/nprobe/cli_options.html, https://www.iana.org/assignments/ipfix/ipfix-information-elements.csv);
lookup by an AI assistant.

| Field | Documented | Edit on attacker packet 1 | Packet 2 | Last | All | Agrees? |
|---|---|---|---|---|---|---|
| MIN_TTL / MAX_TTL | nProbe "Min/Max flow TTL"; IANA (IDs 52, 53) "any packet in this Flow" | 0 / 0 | 2,625 / 743 | 2,625 / 742 | 3,373 / 3,373 | No: packet 1 never counts, which neither source states |
| TCP_WIN_MIN_IN / MAX_IN | "Min/Max TCP Window (src->dst)", which packets not stated | 3,368 / 3,368 | 0 / 3,368 | 0 / 3,367 | 3,373 / 3,373 | Yes (the edit adds 1, so only the max moves after packet 1) |
| TCP_FLAGS, CLIENT_TCP_FLAGS | "Cumulative of all flow / client TCP flags" (CWR edit) | 3,368 | 3,368 | 3,368 / 3,367 | - | Yes |
| CLIENT_ / SERVER_NW_LATENCY_MS | "Network TCP 3WH RTT/2 ..." | 0 | 3,366 (CWR, PSH, 1 ms delay) | 0 | - | Yes: packet 2 is the handshake ACK; a flag edit there moves the latency fields too |
| SRC_TOS / DST_TOS | "TOS/DSCP (src->dst)" | not in this template | | | | Template choice, so DSCP edits reach no field |
| IP identification | no nProbe field; IANA fragmentIdentification (54) unused | 0 | - | - | 0 | Yes: no field can carry it |
Single-record changes (SERVER_TCP_FLAGS after a last-packet flag edit, TCP_WIN_MAX_OUT after a last-packet window edit, DURATION_OUT) are listed in the JSON and are not reach.
