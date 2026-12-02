#!/usr/bin/env python3
# Edge-weighted structure-aware campaign (hardening run).
import subprocess, json, struct, re, random, os, sys
TMP="/tmp/_fh_pkt.bin"; ALLOW="10.10.0.1"
N = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
def ip2b(s): return bytes(int(x) for x in s.split("."))

def build(src=ALLOW, dst="10.10.0.2", ihl=5, total=None, proto=17, ttl=64,
          frag=0, payload=b"FOCAL", options=b""):
    eth = bytes.fromhex("aabbccddee01aabbccddee02") + struct.pack("!H",0x0800)
    l4  = struct.pack("!HHHH",1234,4321,8+len(payload),0)+payload if proto==17 else payload
    if total is None: total = 20 + len(options) + len(l4)
    iph = struct.pack("!BBHHHBBH",(4<<4)|(ihl&0xf),0,total,0x1234,frag,ttl,proto,0)+ip2b(src)+ip2b(dst)+options
    return eth + iph + l4

def well_formed(p):
    return (len(p) >= 34 and p[12:14]==b"\x08\x00" and (p[14]>>4)==4
            and (p[14]&0xf)==5 and len(p) >= 34)

def mutate():
    k = random.random()
    if k < 0.25:    # valid allowlisted
        pl=bytes(random.randrange(256) for _ in range(random.randint(0,300)))
        return build(ttl=random.randint(1,255), proto=random.choice([6,17,1,random.randint(0,255)]), payload=pl)
    if k < 0.35:    # valid non-allowlisted
        return build(src=f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}")
    if k < 0.65:    # bad ihl / total_len / frag
        return build(ihl=random.choice([0,1,4,6,15]), total=random.randint(0,65535),
                     frag=random.randint(0,0xffff), payload=bytes(random.randint(0,120)))
    if k < 0.82:    # IP options (ihl claims options, maybe mismatched)
        ih=random.randint(6,15); opt=bytes(random.randrange(256) for _ in range((ih-5)*4 - random.choice([0,0,4,-4] if ih>6 else [0])))
        return build(ihl=ih, options=opt, payload=bytes(random.randint(0,60)))
    p=build(payload=bytes(80)); return p[:random.randint(14,len(p))]   # truncate in-bounds

def read_seq():
    out=json.loads(subprocess.check_output(["bpftool","-j","map","dump","name","evidence_seq"]))
    v=out[0].get("value") or out[0].get("formatted",{}).get("value")
    b=bytes(int(x,16) if isinstance(x,str) else int(x) for x in v)
    return struct.unpack("<Q", b.ljust(8,b"\x00")[:8])[0]

def run(path):
    try:
        o=subprocess.check_output(["bpftool","prog","run","name","xdp_pqc_tag",
            "data_in",path,"data_out","/tmp/_o.bin","repeat","1"],stderr=subprocess.STDOUT).decode()
    except subprocess.CalledProcessError as e:
        return None, e.output.decode(errors="replace")
    m=re.search(r"Return value:\s*(\d+)",o); return (int(m.group(1)) if m else None), o

def main():
    counts={}; findings=[]
    for it in range(N):
        pkt=mutate(); open(TMP,"wb").write(pkt)
        allow = well_formed(pkt) and pkt[26:30]==ip2b(ALLOW)
        if allow:
            s0=read_seq(); rv,_=run(TMP); s1=read_seq()
            if rv==2 and s1<=s0: findings.append(("NO_EVIDENCE",it,pkt.hex()))
            if rv not in (2,):   findings.append((f"WF_VERDICT_{rv}",it,pkt.hex()))
        else:
            rv,_=run(TMP)
        if rv==0: findings.append(("ABORTED",it,pkt.hex()))
        counts[rv]=counts.get(rv,0)+1
        if (it+1)%1000==0: print(f"  ...{it+1}/{N}  findings so far: {len(findings)}")
    verd={0:"ABORTED",1:"DROP",2:"PASS",3:"TX",4:"REDIRECT",None:"RUNNER-ERR"}
    print(f"\nran {N} edge-weighted packets")
    for k in sorted(counts,key=lambda x:(x is None,x)): print(f"  {verd.get(k,'?'):11}: {counts[k]}")
    print(f"ORACLE findings: {len(findings)}")
    if findings:
        os.makedirs("findings3",exist_ok=True)
        for tag,it,hx in findings[:60]:
            open(f"findings3/{tag}_{it}.bin","wb").write(bytes.fromhex(hx)); print(f"  ! {tag} @ {it}")
        print("saved to findings3/")
    else:
        print("no violations — invariant held across the whole campaign ✓")

if __name__ == "__main__":
    main()
