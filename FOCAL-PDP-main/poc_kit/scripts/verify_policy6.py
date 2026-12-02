#!/usr/bin/env python3
# Step 6 transition-aware verifier: cross-stage policy->execution consistency
# ACROSS a live key-generation rotation. Each executed packet's key generation
# is checked against the generation ACTIVE AT ITS TIME, reconstructed from the
# committed gen_transitions log, with an in-flight tolerance around each commit.
# class_events (XDP) is folded in when present (skip with --no-class).
import json, subprocess, struct, sys
XE="/sys/fs/bpf/crypto_events"; CE="/sys/fs/bpf/class_events"
GT="/sys/fs/bpf/gen_transitions"; AG="/sys/fs/bpf/active_gen"; RC="/tmp/receipts.txt"
TOL_NS=2_000_000      # 2 ms: a packet within this of a commit may legitimately straddle
REQUIRE_MODE=2        # PQC
NO_CLASS="--no-class" in sys.argv
def dump(p): return json.loads(subprocess.check_output(["bpftool","map","dump","pinned",p,"-j"]))
def vb(e):
    v=e.get("value") or e.get("formatted",{}).get("value"); return bytes(int(x,16) if isinstance(x,str) else int(x) for x in v)
# executed (crypto) events — authoritative per-packet record
cry={}
for e in dump(XE):
    b=vb(e).ljust(32,b"\x00")[:32]; pid,ts,mu,kg,ok,pr=struct.unpack("<QQIIII",b)
    if pr: cry[pid]=dict(ts=ts,mu=mu,kg=kg,ok=ok)
# classification (optional)
cls={}
if not NO_CLASS:
    try:
        for e in dump(CE):
            b=vb(e).ljust(40,b"\x00")[:40]; sid,pid,ts,mode,pv,kg,pr=struct.unpack("<QQQIIII",b)
            if pr: cls[pid]=dict(mode=mode,pv=pv,kg=kg)
    except Exception: pass
# transition log
trans=[]
for e in dump(GT):
    b=vb(e).ljust(24,b"\x00")[:24]; cseq,gen,pad,ts=struct.unpack("<QIIQ",b)
    if gen: trans.append((ts,gen,cseq))
trans.sort()
# active gen now
agen=0
try:
    for e in dump(AG):
        agen=struct.unpack("<I",vb(e).ljust(4,b"\x00")[:4])[0]
except Exception: pass
# receipts: "pid ok|FAIL genN"
rcpt={}
try:
    for ln in open(RC):
        a=ln.split()
        if len(a)>=2:
            pid=int(a[0]); ok=1 if a[1]=="ok" else 0
            g=int(a[2][3:]) if len(a)>=3 and a[2].startswith("gen") else None
            rcpt[pid]=(ok,g)
except FileNotFoundError: pass
# initial gen = gen used by earliest executed packet
init_gen = cry[min(cry,key=lambda p:cry[p]["ts"])]["kg"] if cry else agen
def active_at(ts):
    g=init_gen
    for (tts,tg,_) in trans:
        if ts>=tts: g=tg
    return g
def near_boundary(ts): return any(abs(ts-tts)<=TOL_NS for (tts,_,_) in trans)
viol=[]; straddle=0
for pid in sorted(cry):
    c=cry[pid]; mu,kg,ok,ts=c["mu"],c["kg"],c["ok"],c["ts"]
    if not ok:
        viol.append((pid,f"C2 encryption refused/failed (ok=0, active_gen={kg})"))
    if ok and REQUIRE_MODE==2 and mu!=2:
        viol.append((pid,f"C3 DOWNGRADE: PQC required, used mode {mu}"))
    if ok:
        exp=active_at(ts)
        if kg!=exp:
            if near_boundary(ts): straddle+=1
            else: viol.append((pid,f"C5 GEN MISMATCH: used gen {kg}, active was gen {exp}"))
    cl=cls.get(pid)
    if cl is not None and cl["mode"]!=REQUIRE_MODE:
        viol.append((pid,f"C1 class mode {cl['mode']} != required {REQUIRE_MODE}"))
    r=rcpt.get(pid)
    if r is None:
        viol.append((pid,"C7 no receipt (not delivered/authenticated)"))
    else:
        rok,rg=r
        if not rok: viol.append((pid,"C7 receiver auth FAILED"))
        elif ok and rg is not None and rg!=kg: viol.append((pid,f"C7 receipt gen {rg} != executed gen {kg}"))
print(f"executed (crypto) events : {len(cry)}")
print(f"classification events    : {len(cls)}"+("  (class leg off)" if NO_CLASS else ("" if cls else "  (none/XDP off)")))
print(f"receipts                 : {len(rcpt)}")
print(f"active_gen now            : {agen}   initial_gen : {init_gen}")
print(f"transitions logged        : "+(", ".join(f'->gen{g}@{t}' for (t,g,_) in trans) if trans else "none"))
print(f"in-flight straddles (<= {TOL_NS//1000000}ms of a commit, allowed): {straddle}")
if viol:
    print(f"RESULT                   : VIOLATIONS ({len(viol)})")
    for pid,m in viol[:40]: print(f"  pid={pid}: {m}")
    sys.exit(1)
print("RESULT                   : OK - every executed packet used the generation active at its time; no downgrade; receiver authenticated")
