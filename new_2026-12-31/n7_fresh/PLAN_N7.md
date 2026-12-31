# N7: one fair test on a network that no program of this project has read

Written December 31, 2026, before any capture of this test was downloaded.

## Why
174 of the 3,000 go-flows rows and 190 of the 3,000 nProbe rows of the Tuesday test had been read by earlier programs. The nProbe code of N6 was changed while some scored Tuesday rows were recorded, so N6 is a development result. Both need one test on new traffic.

## Data
CTU-Normal, Stratosphere project, https://mcfp.felk.cvut.cz/publicDatasets/ . Normal traffic of single hosts, April and May 2017, a different network from CIC-IDS-2017. A search of this folder found no program, plan or result that uses it (two text files of papers and process lists name the word only).
Captures, chosen from the public size list alone: every capture from CTU-Normal-20 to 32 whose original file is under 300 MB. These are 20, 21, 23, 24, 26 and 28.
fetch_cut.py keeps every IPv4 TCP packet that is not a fragment, in file order, cut to 128 bytes with the original length kept, as repair3/draw.py did. No sampling.

## Rows
Connections of 2 to 200 packets that the recorder writes as exactly one row with the same client side. All captures are pooled and sorted by the MD5 of capture name, first packet time and first sequence number. The first 3,000 are taken, or all if there are fewer. Connections of one packet are counted and left out.

## Programs, frozen in MD5_N7 before the download
- go-flows: the 21 files of auto/FREEZE_1.md5, with the writer of N4. All 48 learned columns are asked for and compared.
- nProbe: the same 21 files with n6lib.py, n6_invert.py and n6_rules.json as they stood on December 30. 27 columns are compared, ICMP_IPV4_TYPE among them although its rule was not learned.
No line changes after the first new capture is read. A crash in reading or writing a file may be repaired and is written down. A wrong answer may not.

## Pass marks, each recorder apart
At least 99 percent of the taken rows match the original in every compared column after replay. A row not built, or not written as one row, is a miss. Counts per capture and misses per column are reported. The nProbe match on the 19 older columns stands beside it.

## Forecast (guess)
go-flows met 0.75. nProbe on 27 columns met 0.45, since its code was fitted to Tuesday rows and new traffic will have other repeats and TCP options.

## Run place
go-flows on the laptop. nProbe on the PC when it is reachable, in /dev/shm, with the memory gate of record_n6.sh. The PC was offline when this was written.

## Not shown
One lab, single hosts, normal traffic, 2017. No attack, no model, no packet sent over a network.
