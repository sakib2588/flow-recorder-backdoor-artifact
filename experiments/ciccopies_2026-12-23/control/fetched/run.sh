
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 LOKY_MAX_CPU_COUNT=1
cd /data/fleet-work/1223-211812-ad2c/in || exit 1
nice -n 10 bash -c 'bash run.sh' > /data/fleet-work/1223-211812-ad2c/log.txt 2>&1
echo $? > /data/fleet-work/1223-211812-ad2c/exit.txt
