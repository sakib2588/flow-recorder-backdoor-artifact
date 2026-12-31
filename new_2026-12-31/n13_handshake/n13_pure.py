"""EXPLORATORY, after the result. Same arrangement as the test; only the writer differs: packet 3 sends its extra length as option padding when it can, so that it is a pure ACK. Writes TAG purE."""
import sys,runpy,hs
src=open("hs.py").read(); a="opt=L-40 if (fl&2 or fin[s]) and bare(L) else 0"; assert src.count(a)==1
i=src.index("def write("); j=src.index("def cs("); exec(compile(src[i:j].replace(a,"opt=L-40 if (fl&2 or fin[s] or j==2) and bare(L) else 0"),"w","exec"),hs.__dict__)
sys.argv=["n13.py","pure","0","3000"]; runpy.run_path("n13.py",run_name="__main__")
