# Step 1 of the proposal "a published backdoor in its own set-up", December 25, 2026, 6:03 PM
Source: official GitHub repository of Tstat (last push 2026-10-28), dl/tstat_git.tar.gz, md5 9f507f1cd21b1102964bd45510d6d425.
- src/tstat/tcp.c lines 901 to 920: every packet that reaches the flow statistics updates ttl_min and ttl_max of its side, the first packet too. The same in udp.c lines 411 to 426.
- No filter on the packet index and none on copies before these lines (tcp_flow_stat, from line 534).
- So one client packet at 66 writes c_ttl_max = 66 like the typed trigger, and the lowest TTL stays, if the flow has two or more client packets. With one client packet both fields become 66, where the typed record keeps the old minimum.
- Decision, as agreed with the author: not promising for novelty, stop. No 7.4 GB download, no run.
- Limit: this is the version of October 2026, the data were made earlier with a version that is not named.
