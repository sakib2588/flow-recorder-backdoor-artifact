# inside the CICFlowMeter container
set -u; L=/w/CICFlowMeter/jnetpcap/linux/jnetpcap-1.4.r1425; CP="/w/CICFlowMeter/target/*:/w/CICFlowMeter/target/dependency/*"; n=0; mkdir -p /o/again; cd /o
java -Xmx2g -Djava.library.path=$L -cp "$CP" cic.cs.unb.ca.ifm.Cmd /b/plain.pcap /o/again/ > /o/run_again.txt 2>&1 || { echo CFM_FAIL; tail -5 /o/run_again.txt; exit 1; }
for f in /b/*.pcap; do java -Xmx2g -Djava.library.path=$L -cp "$CP" cic.cs.unb.ca.ifm.Cmd "$f" /o/ > "/o/run_$(basename "$f" .pcap).txt" 2>&1 || { echo "CFM_FAIL $f"; exit 1; }; n=$((n+1)); done; echo CFM_DONE $n
