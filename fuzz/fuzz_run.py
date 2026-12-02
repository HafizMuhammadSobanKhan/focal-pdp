#!/usr/bin/env python3
# Run ONE packet through the XDP program and report: verdict + whether an
# evidence record was written (seq counter delta). This is the fuzzing oracle.
import subprocess, json, sys, struct, re

def read_seq():
    out = json.loads(subprocess.check_output(
        ["bpftool","-j","map","dump","name","evidence_seq"]))
    val = out[0].get("value") or out[0].get("formatted",{}).get("value")
    if isinstance(val, dict):
        return int(list(val.values())[0])
    b = bytes(int(x,16) if isinstance(x,str) else int(x) for x in val)
    return struct.unpack("<Q", b.ljust(8,b"\x00")[:8])[0]

def run_pkt(path):
    out = subprocess.check_output(
        ["bpftool","prog","run","name","xdp_pqc_tag",
         "data_in",path,"data_out","/tmp/_out.bin","repeat","1"],
        stderr=subprocess.STDOUT).decode()
    m = re.search(r"Return value:\s*(\d+)", out)
    return (int(m.group(1)) if m else None), out.strip()

def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "seed.bin"
    s0 = read_seq()
    rv, raw = run_pkt(path)
    s1 = read_seq()
    verdicts = {0:"ABORTED",1:"DROP",2:"PASS",3:"TX",4:"REDIRECT"}
    print(f"packet   : {path}")
    print(f"verdict  : {rv} ({verdicts.get(rv,'?')})")
    print(f"evidence : seq {s0} -> {s1}  (record written: {'YES' if s1>s0 else 'NO'})")

if __name__ == "__main__":
    main()
