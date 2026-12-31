cd "$(dirname "$0")"
printf '%s\n' "20 2017-04-30_win-normal.pcap" "21 2017-05-02_kali-normal.pcap" "23 2017-04-18_win-normal.pcap" "24 2017-04-19_win-normal.pcap" "26 2017-04-28_normal.pcap" "28 2017-05-01_normal.pcap" | xargs -P 6 -L 1 sh -c 'python3 fetch_cut.py "$0" "$1" "work/ctu$0.pcap" || echo "FAILED $0"'
ls -l work/ctu*.pcap
