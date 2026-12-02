#!/usr/bin/env python3
import json, subprocess, sys, struct, time
EV_RING=1024
REC="<QQQIIIIQ"; RECSZ=struct.calcsize(REC)
EVP="/sys/fs/bpf/evidence"; SEQP="/sys/fs/bpf/evidence_seq"
def dump(p): return json.loads(subprocess.check_output(["bpftool","map","dump","pinned",p,"-j"]))
def _b(f): return bytes(int(x,16) if isinstance(x,str) else int(x) for x in f)
def vb(e):
    v=e.get("value")
    if v is None and "formatted" in e: v=e["formatted"].get("value")
    return _b(v)
def ki(e):
    k=e.get("key")
    if k is None and "formatted" in e: k=e["formatted"].get("key")
    return int.from_bytes(_b(k)[:4],"little")
def head(): return int.from_bytes(vb(dump(SEQP)[0])[:8],"little")
def read_slots():
    d={}
    for e in dump(EVP):
        b=vb(e).ljust(RECSZ,b"\x00")[:RECSZ]
        fk,ts,seq,src,mode,verd,prim,commit=struct.unpack(REC,b)
        if ts==0: continue
        d[ki(e)]=(seq,commit)
    return d
def analyze(slots, lo, hi):
    missing=[]; torn=[]
    for s in range(lo,hi+1):
        sl=s%EV_RING; r=slots.get(sl)
        if r is None: missing.append(s); continue
        seq,commit=r
        if seq==s:
            if commit!=seq: torn.append(s)
        elif seq>s and (seq-s)%EV_RING==0:
            pass            # overwritten by live forward progress -> ok
        else:
            missing.append(s)   # older/suppressed record in slot
    return missing,torn
def main():
    h0=head(); slots=read_slots()
    if h0==0: print("no records yet"); return 0
    hi=h0-1; lo=max(0,hi-EV_RING+1)
    missing,torn=analyze(slots,lo,hi)
    if missing or torn:                 # confirm across a 2nd snapshot
        time.sleep(0.004); s2=read_slots()
        m2,t2=analyze(s2,lo,hi)
        missing=sorted(set(missing)&set(m2)); torn=sorted(set(torn)&set(t2))
    h1=head()
    print(f"total written   : {h0}")
    print(f"retained window : {lo} .. {hi}  ({hi-lo+1} records)")
    if lo>0: print(f"aged out (ok)   : seq 0 .. {lo-1} legitimately overwritten")
    if h1!=h0: print(f"NOTE: counter moved {h0}->{h1} during read (live writer)")
    if missing or torn:
        print(f"RESULT          : TAMPER DETECTED  missing={missing[:8]} torn={torn[:8]}")
        return 1
    print("RESULT          : OK - all retained records present and consistent")
    return 0
if __name__=="__main__": sys.exit(main())
