# inside the Zeek container: every capture of /b (read-only) -> /o/<name>.log
set -u; n=0
one() { w=$(mktemp -d); cd $w; zeek -r "$1" > /dev/null 2> err.txt || { echo "ZEEK_FAIL $1"; cat err.txt; return 1; }; cp conn.log "/o/$2.log"; }
one /b/plain.pcap plain_again || exit 1
for f in /b/*.pcap; do one "$f" "$(basename "$f" .pcap)" || exit 1; n=$((n+1)); done; echo ZEEK_DONE $n
