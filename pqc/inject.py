#!/usr/bin/env python3
# inject a single fault into a crypto_events slot, preserving ts (so active-gen reconstruction is real)
import sys,json,subprocess,struct
XE="/sys/fs/bpf/crypto_events"
pid=int(sys.argv[1]); fault=sys.argv[2]; slot=pid%1024
key=struct.pack("<I",slot); keyhex=[f"{b:02x}" for b in key]
out=json.loads(subprocess.check_output(["bpftool","map","lookup","pinned",XE,"key","hex"]+keyhex+["-j"]))
val=out.get("value") or out.get("formatted",{}).get("value")
b=bytearray(int(x,16) if isinstance(x,str) else int(x) for x in val); b=(bytes(b)+bytes(32))[:32]
p,ts,mu,kg,ok,pr=struct.unpack("<QQIIII",b)
if   fault=="earlygen":   kg=2   # used new gen before commit
elif fault=="stalekey":   kg=1   # used old gen after commit
elif fault=="missingkey": ok=0   # refused/failed (no key)
elif fault=="downgrade":  mu=1   # PQC->classical downgrade
else: print("unknown fault"); sys.exit(1)
nb=struct.pack("<QQIIII",p,ts,mu,kg,ok,pr)
valhex=[f"{x:02x}" for x in nb]
subprocess.check_call(["bpftool","map","update","pinned",XE,"key","hex"]+keyhex+["value","hex"]+valhex)
print(f"injected {fault} -> pid={pid} (slot {slot}): mode={mu} key_gen={kg} ok={ok}")
