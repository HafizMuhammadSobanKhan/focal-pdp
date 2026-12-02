#!/usr/bin/env python3
"""FOCAL T2.4.3 southbound gRPC agent — wraps polctl/genctl/sessctl + verifier.
Run as root:  sudo python3 focal_agent.py   (binds 0.0.0.0:50051)"""
import grpc, subprocess, re, time, json, os
from concurrent import futures
import focal_southbound_pb2 as pb
import focal_southbound_pb2_grpc as rpc

KIT      = "/home/soban/focal-pdp-kit/pqc"
VERIFIER = "/home/soban/focal-pdp-kit/FOCAL-PDP-main/poc_kit/scripts/verify_policy6.py"
BPF      = "/sys/fs/bpf"
POLCTL, GENCTL, SESSCTL = KIT+"/polctl", KIT+"/genctl", KIT+"/sessctl"
RECEIPTS = "/tmp/receipts.txt"

def run(args):
    p = subprocess.run(args, capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr

def ifindex_of(name):
    if not name: return None
    if name.isdigit(): return name
    try: return open(f"/sys/class/net/{name}/ifindex").read().strip()
    except Exception: return None

def _dump(path):
    rc,o,e = run(["bpftool","-j","map","dump","pinned",f"{BPF}/{path}"])
    if rc!=0: return None
    try: return json.loads(o)
    except Exception: return None

def active_gen():
    d = _dump("active_gen")
    if not d: return 0
    try:
        v = d[0].get("value") or d[0].get("formatted",{}).get("value")
        if isinstance(v,list): return int.from_bytes(bytes(int(x,16) for x in v),"little")
        return int(v)
    except Exception: return 0

def receipts_count():
    try: return sum(1 for _ in open(RECEIPTS))
    except Exception: return 0

def verify_counts():
    """(ok, classified, encrypted, receipts, [violations]) from the verifier; best-effort."""
    rc,o,e = run(["python3", VERIFIER]); txt=o+e
    ok = "RESULT OK" in txt or ("OK" in txt and "VIOLATION" not in txt.upper())
    def num(pat):
        m=re.search(pat, txt);  return int(m.group(1)) if m else 0
    cls = num(r'(\d+)\s*classified'); enc = num(r'(\d+)\s*crypto'); rcp = num(r'(\d+)\s*receipt')
    viols=[]
    for m in re.finditer(r'(C[1-7]).{0,80}', txt):
        if "violation" in m.group(0).lower(): viols.append((m.group(1), m.group(0)[:70]))
    return ok, cls, enc, (rcp or receipts_count()), viols

class Agent(rpc.FocalSouthboundServicer):
    def __init__(self):
        self.ver = 0; self.active_ver = 0
        self.staged = {}; self.committed = []
    def _applied(self):
        return pb.AppliedState(policy_version=self.active_ver, active_gen=active_gen(), flows=self.committed)

    def PreparePolicy(self, req, ctx):
        self.ver += 1; ver = self.ver
        for f in req.flows:
            args=[POLCTL,"stage",str(ver),f.src,str(int(f.mode)),"1" if f.allow else "0"]
            ix=ifindex_of(f.egress_if)
            if ix: args.append(ix)
            rc,o,e=run(args)
            if rc!=0: ctx.abort(grpc.StatusCode.INTERNAL, f"stage failed: {(e or o).strip()}")
            if f.requires_key_gen: run([POLCTL,"reqgen",str(ver),str(f.requires_key_gen)])
        self.staged[ver]=list(req.flows)
        return pb.PrepareResult(policy_version=ver, staged=True)

    def CommitPolicy(self, req, ctx):
        rc,o,e=run([POLCTL,"commit",str(req.policy_version)]); txt=(e or o)
        if rc==3 or "refuse" in txt.lower(): ctx.abort(grpc.StatusCode.FAILED_PRECONDITION, txt.strip())
        if rc!=0: ctx.abort(grpc.StatusCode.INTERNAL, txt.strip())
        self.committed=self.staged.get(req.policy_version,[]); self.active_ver=req.policy_version
        return self._applied()
    def RollbackPolicy(self, req, ctx): return self._applied()
    def GetAppliedState(self, req, ctx): return self._applied()

    def InstallGeneration(self, req, ctx):
        rc,o,e=run([GENCTL,"install",str(req.gen)])
        return pb.OpResult(ok=(rc==0), error_code="" if rc==0 else (e or o).strip())
    def ActivateGeneration(self, req, ctx):
        rc,o,e=run([GENCTL,"activate",str(req.target_gen)]); txt=o+e
        if rc!=0 or "refuse" in txt.lower():
            ctx.abort(grpc.StatusCode.FAILED_PRECONDITION, txt.strip() or "activate refused")
        m=re.search(r'cseq=(\d+)', txt); fe=int(m.group(1)) if m else 0
        return pb.CommitResult(committed=True, applied_gen=req.target_gen, commit_ts=int(time.time()*1e9),
                               first_effect_seq=fe, first_effect_observed=bool(m), error_code="")
    def RollbackGeneration(self, req, ctx): return self.ActivateGeneration(req, ctx)
    def RetireGeneration(self, req, ctx): return pb.OpResult(ok=False, error_code="UNIMPLEMENTED")
    def ListGenerations(self, req, ctx):
        rc,o,e=run([GENCTL,"show"]); gens=[int(x) for x in re.findall(r'\b(\d+)\b', o)]
        return pb.GenList(installed=sorted(set(gens)), active=active_gen())

    def GetSession(self, req, ctx):
        ok,cls,enc,rcp,viols = verify_counts()
        return pb.SessionStatus(session_id=req.session_id, active_gen=active_gen(),
                                policy_version=self.active_ver, verification_ok=ok,
                                classified=cls, encrypted=enc, receipts=rcp, violations=len(viols),
                                last_update_ts=int(time.time()*1e9))
    def GetVerificationStatus(self, req, ctx):
        ok,_,_,_,viols = verify_counts()
        return pb.VerificationStatus(ok=ok, violations=[pb.Violation(check=c, detail=d) for c,d in viols])
    def GetEvidence(self, req, ctx):
        trans=[]; d=_dump("gen_transitions") or []
        return pb.EvidenceBatch(records=[], transitions=trans)
    def StreamTelemetry(self, req, ctx):
        while ctx.is_active():
            yield pb.TelemetryPoint(ts=int(time.time()*1e9), active_gen=active_gen(),
                policy_version=self.active_ver, classified=0, encrypted=0,
                receipts=receipts_count(), violations=0, events_lost=0)
            time.sleep(1)

def main():
    s=grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    rpc.add_FocalSouthboundServicer_to_server(Agent(), s)
    s.add_insecure_port("0.0.0.0:50051")
    s.start(); print("FOCAL southbound agent listening on 0.0.0.0:50051", flush=True); s.wait_for_termination()

if __name__=="__main__": main()
