#!/bin/bash
# Server only: same Python and library versions as the laptop. Our copied NumPy, SciPy and scikit-learn come first. PyTorch is imported from the thesis environment, read only, and not used by a forest.
B=$HOME/fleet-work/c4_random
exec $HOME/.local/share/uv/python/cpython-3.12.13-linux-x86_64-gnu/bin/python3.12 -I -B -c 'import sys,runpy; b=sys.argv[1]; sys.path.insert(0,b+"/libs"); sys.path.append("$HOME/fleet-work/thesis_env_dir/env/lib/python3.12/site-packages"); sys.argv=sys.argv[2:]; runpy.run_path(sys.argv[0], run_name="__main__")' $B "$@"
