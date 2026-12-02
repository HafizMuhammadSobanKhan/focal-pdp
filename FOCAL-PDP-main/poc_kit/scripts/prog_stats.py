#!/usr/bin/env python3
import sys, json, subprocess
d = json.loads(subprocess.check_output(["bpftool","-j","prog","show","name","xdp_pqc_tag"]))
d = d[0] if isinstance(d, list) else d
print("run_time_ns", d.get("run_time_ns", 0), "run_cnt", d.get("run_cnt", 0))
