#!/usr/bin/env python3
# Step 5 M1 cross-stage verifier: correlate XDP classification + gateway encryption
# + receiver authentication by packet_id; check C1-C7 against the committed snapshot
# of each packet's policy version.
import json, subprocess, struct, sys
CE="/sys/fs/bpf/class_events"; XE="/sys/fs/bpf/crypto_events"; RC="/tmp/receipts.txt"
POLICY={1:{"mode":2,"key_gen":1}}   # committed snapshot: v1 requires PQC(2), key_gen 1
def dump(p): return json.loads(subprocess.check_output(["bpftool","map","dump","pinned",p,"-j"]))
def vb(e):
    v=e.get("value") or e.get("formatted",{}).get("value"); return bytes(int(x,16) if isinstance(x,str) else int(x) for x in v)
cls={}
for e in dump(CE):
    b=vb(e).ljust(40,b"\x00")[:40]; sid,pid,ts,mode,pv,kg,pr=struct.unpack("<QQQIIII",b)
    if pr: cls[pid]=(mode,pv,kg)
cry={}
for e in dump(XE):
    b=vb(e).ljust(32,b"\x00")[:32]; pid,ts,mu,kg,ok,pr=struct.unpack("<QQIIII",b)
    if pr: cry[pid]=(mu,kg,ok)
rcpt={}
try:
    for ln in open(RC):
        a=ln.split()
        if len(a)==2: rcpt[int(a[0])]=int(a[1])
except FileNotFoundError: pass
viol=[]
for pid in sorted(cls):
    mode,pv,kg=cls[pid]; snap=POLICY.get(pv)
    if not snap: viol.append((pid,f"C5 unknown policy_version {pv}")); continue
    if mode!=snap["mode"]: viol.append((pid,f"C1 class mode {mode} != policy {snap['mode']}"))
    c=cry.get(pid)
    if c is None: viol.append((pid,"C2 classified but NOT encrypted"))
    else:
        mu,ckg,ok=c
        if not ok: viol.append((pid,"C2 encryption ok=0"))
        if mu!=mode: viol.append((pid,f"C2 mode_used {mu} != classified {mode}"))
        if snap["mode"]==2 and mu!=2: viol.append((pid,f"C3 DOWNGRADE: PQC required, used {mu}"))
        if ckg!=snap["key_gen"]: viol.append((pid,f"C4 key_gen {ckg} not authorized ({snap['key_gen']})"))
    r=rcpt.get(pid)
    if r is None: viol.append((pid,"C7 no receipt (not delivered/authenticated)"))
    elif r!=1: viol.append((pid,"C7 receiver auth FAILED"))
print(f"packets classified : {len(cls)}")
print(f"encryption events  : {len(cry)}")
print(f"receipts           : {len(rcpt)}")
if viol:
    print(f"RESULT             : VIOLATIONS ({len(viol)})")
    for pid,m in viol[:30]: print(f"  pid={pid}: {m}")
    sys.exit(1)
print("RESULT             : OK - every classified packet was encrypted with the authorized mode/key and authenticated by the receiver")
