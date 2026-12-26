# Reading rules of YAF 2.19.3 with `--idle-timeout 60 --active-timeout 120 --no-stats`

Paths are under source/yaf-2.19.3/src unless they start with `fixbuf:`, which means source/libfixbuf-2.4.2/src.

## Which packets count
- **Clock.** The flow table keeps the largest packet time seen. A packet with an earlier time is dropped for every flow, not only its own, because `--force-read-all` is off (yaftab.c:3007-3014, yaf.c:124, 3154). An equal time is accepted. So one packet delayed by 1 ms removes every packet of the capture that follows it in the file with an earlier time.
- **Decoding.** ARP and every type other than IPv4 and IPv6 is skipped (decode.c:1790-1806). VLAN 0x8100, MPLS and PPPoE headers are removed (decode.c:586-664). Packets whose capture is too short for the IP or transport header are skipped (decode.c:913, 1238-1259, 1352, 1393). Checksums are never read. A capture cut later in the packet still counts in full, because octets come from the IP length (decode.c:926, yaftab.c:3260).
- **IP length smaller than the header** (for example 0 from segmentation offload): the unsigned length wraps and the packet is decoded and counted with that length (decode.c:930-964).
- **IPv4 fragments** are joined by addresses, protocol and IP identification (yafrag.c:150-175). Only a complete datagram counts, as one packet at the time of the piece that completes it (yafrag.c:391-440, 564-640). Pieces older than the newest fragment are rejected (yafrag.c:564). Unfinished datagrams are lost, and a node expires after 30 s (yafrag.c:447-476). The first piece that arrives sets the type of service (yafrag.c:326, 647).
- **IPv6 fragments never complete**, because "more" is always set (decode.c:1046).

## When a record begins and ends
- The key is addresses, ports, protocol, version and VLAN (yaftab.c:654-690). Type of service is not in it. The first packet of a record is "forward"; a packet with the reversed key is "reverse" (yaftab.c:2048-2081). ICMP type and code are not swapped, so request and reply are two flows (yaftab.c:754).
- On each packet, in this order: more than 120 s since the start of the record closes it as active (reason 2, yaftab.c:3111-3117), otherwise more than 60 s since its last packet closes it as idle (reason 1, yaftab.c:3140-3144). Both tests are strict (include/yaf/yaftime.h:403). The packet then opens a new record with its own direction as forward.
- After the packet is counted, RST from either side closes the record, and so does FIN plus a following ACK from both sides (reason 3, yaftab.c:2639-2660, 3338-3342). Later packets open a new record.
- Packets are read in batches of 64 (yafcap.c:122, 1199). After a batch the table is flushed if more than 5 s of capture time passed since the last flush, or 2,500 closed records wait (yaftab.c:112, 121, 3458-3467). The flush closes records whose last packet is more than 60 s old, as idle (yaftab.c:3482-3487). This decides between reasons 1 and 2 for long gaps.
- At the end of the file idle records are closed first, the rest get reason 4 (yaftab.c:3484-3505).

## How the exported fields are filled
| Field | Rule | Source |
|---|---|---|
| flowStart, flowEnd | time of the first and last counted packet | yaftab.c:2129, 3266; yafcore.c:2415 |
| reverseFlowDelta | first reverse packet minus start, in ms and in microseconds | yaftab.c:3166-3170; yafcore.c:2425 |
| packet and octet counts | counted packets and their IP lengths, per side | yaftab.c:3260 |
| ipClassOfService | the byte of the first forward packet | yaftab.c:2126; yafcore.c:2518 |
| reverseIpClassOfService | the byte of the last reverse packet; set before the timeout test, so a reverse packet that ends a record by timeout also overwrites the value in the old one | yaftab.c:2075, 3111; yafcore.c:2519 |
| initialTCPFlags, tcpSequenceNumber | first packet of the side; replaced by a later packet whose sequence number is not above the stored one | yaftab.c:2622-2635 |
| unionTCPFlags | OR of the flags of the other packets; a replaced initial value is added | yaftab.c:2622-2630 |
| flowAttributes | 1: all non-empty segments have the same size (keep-alives excepted); 4: MPTCP; 8: fragments. For non-TCP the IP length is compared | yaftab.c:3174-3230, 3250 |
| flowEndReason | see above | yafcore.c:2480 |
| MPTCP list | only if a join token was seen | yafcore.c:2749-2756 |

Reverse fields exist only if a reverse packet was counted (yafcore.c:2505-2509). TCP flags are the whole byte, CWR included (decode.c:1268). For IPv6 the class is computed without a byte swap, so on a little endian machine it holds flow label bits and not the traffic class (decode.c:257, 1011).

**What is printed.** ipfixDump prints milliseconds in full (fixbuf:ipfixDumpPrint.c:699). For the microsecond start and end it divides the masked fraction by 2^32, which always gives 0 (fixbuf:ipfixDumpPrint.c:712-720). A change of start or end shows only if the millisecond changes. The reverse delta in microseconds is an integer and is printed in full. This element is missing in the libfixbuf copy of cert_ipfix.xml; it is then handled as an unknown 8-octet value and still printed as a number (fixbuf:fbinfomodel.c:367-399, ipfixDumpPrint.c, case FB_OCTET_ARRAY).

**Fields that no record holds:** TTL, TCP window, IP identification, checksum. TTL and window edits therefore change nothing. An identification edit matters only for fragmented packets.

## Consequence for the edits
- ttl, window: 0. ip id: 0 unless fragments are edited.
- dscp@1 and dscp@all: the record that starts with that packet changes, plus split records of the same flow. dscp@2: only if packet 2 starts a record, or is the last reverse packet of a record that began in the other direction.
- cwr flag: the initial or the union flags of the record that holds the packet. push flag: only if no other packet of the union already has it.
- delay: end time and reverse delta of the edited record, and every record that loses a packet to the clock rule.

## Not modeled
- Build options are taken from the documentation: the configure script is not in source/. Application labels, payload, MPLS and non-IP support are taken as off (yaf.pod:750). Labels would need `--max-payload` anyway.
- libpcap is not in source/. End of file and read errors follow its known behavior. If a file ends inside a packet, YAF drops the last batch and all open flows (yafcap.c:1203-1212, yaflush.c:221), which is modeled, but the last unsent IPFIX message is lost too, which is not.
- Bytes past the end of a cut packet are read as 0. YAF would read old memory there, only for malformed lengths.
- Link types: Ethernet, Linux cooked and raw IP only. Other types stop the program with an error.
- Options records (metadata, tombstone) are not flow records and are not counted.
