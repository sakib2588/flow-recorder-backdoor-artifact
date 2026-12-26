# Trigger battery: records changed by one packet edit (3,368 attacker TCP flows), per recorder
recorder | no-edit stability | ttl@1 | ttl@2 | ttl@3 | ttl@last | ttl@all | window@1 | window@2 | window@last | window@all | dscp@1 | dscp@2 | dscp@all | cwr flag@1 | cwr flag@2 | cwr flag@last | push flag@2 | push flag@last | ip id@1 | ip id@all | delay 1 ms@2 | delay 1 ms@last
goflows | re-record diff 0 | 3368 | 3368 | 3368 | 3368 | 3368 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3368 | 3368 | 3368 | 0 | 0 | 0 | 0 | 0 | 1519
nprobe | re-record diff 0 | 0 | 3368 | 3368 | 3367 | 3373 | 3368 | 3368 | 3368 | 3375 | 0 | 0 | 0 | 3368 | 3368 | 3368 | 2666 | 2668 | 0 | 0 | 2 | 3368
argus | re-record diff 0 | 0 | 45 | 54 | 3369 | 3871 | 0 | 45 | 3361 | 3869 | 0 | 45 | 3871 | 14 | 0 | 0 | 0 | 0 | 0 | 2 | 43 | 1601
nfstream | re-record diff 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3356 | 3356 | 3356 | 3354 | 3356 | 0 | 0 | 3378 | 3390
softflowd | re-record diff 2160 | 1592 | 5214 | 4147 | 1487 | 6052 | 3255 | 5505 | 2887 | 3301 | 3824 | 3099 | 5661 | 2754 | 2873 | 1298 | 3644 | 5757 | 6086 | 1460 | 3537 | 4907
flowmeter-go | NO OUTPUT: wrote 0 flows on every capture (first run lacked its ml/parameters files; with them it writes only a header). Row excluded; earlier zeros were a harness failure, not a finding (checked 2026-12-20).
