
export OMP_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2 MKL_NUM_THREADS=2 LOKY_MAX_CPU_COUNT=2
cd /data/fleet-work/1223-210903-5151/in || exit 1
nice -n 10 bash -c 'bash run.sh' > /data/fleet-work/1223-210903-5151/log.txt 2>&1
echo $? > /data/fleet-work/1223-210903-5151/exit.txt
