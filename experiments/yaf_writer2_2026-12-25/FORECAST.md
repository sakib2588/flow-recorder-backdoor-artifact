# Where I trust the prediction least

1. **delay 1 ms@2 and delay 1 ms@last.** The least certain. The count depends on the global clock rule: a delayed packet makes YAF drop all later packets with an earlier time, in any flow. Every dropped packet can change counts, flags, end time, the same-size mark, the close of a record and the split into records. An error in one rule shows here first. Many end times move by less than one millisecond, so the count also rests on the finding that ipfixDump prints the microsecond fraction as 0. If the fraction were printed, these two counts would be higher.
2. **ip id@1 and ip id@all.** Zero unless edited packets are fragmented. With fragments the count rests on the reassembly rules, which few packets test.
3. **dscp@2.** Expected near zero. It is not zero only through split records and records that began with a server packet, so it depends on exact timeouts and on the leak of the reverse byte into a record that just timed out.
4. **push flag@last and cwr flag@last.** The last client packet often comes after the close by FIN or RST and is then a record of its own, where the bit lands in the initial flags. The result depends on the exact close rule.

I trust most: ttl and window (all 0, no such field is stored), then cwr flag@1, dscp@1 and dscp@all (about one record per edited flow, more where a flow is split). IPv6 flows would be an exception for dscp, because YAF reads flow label bits there.
