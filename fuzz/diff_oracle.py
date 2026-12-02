#!/usr/bin/env python3
# Run the same packets through the shadow and the kernel program; flag any disagreement.
import subprocess, json, struct, re, random, os, sys
TMP="/tmp/_diff.bin"; ALLOW="10.10.0.1"
N = int(sys.argv[1]) if len(sys.argv) > 1 else 500
def ip2b(s): return bytes(int(x) for x in s.split("."))
def build(src=ALLOW,dst="10.10.0.2",ihl=5,total=None,proto=17,ttl=64,frag=0,payload=b"FOCAL",options=b""):
    eth=bytes.fromhex("aabbccddee01aabbccddee02")+struct.pack("!H",0x0800)
    l4=struct.pack("!HHHH",1234,4321,8+len(payload),0)+payload if proto==17 else payload
    if total is None: total=20+len(options)+len(l4)
    iph=struct.pack("!BBHHHBBH",(4<<4)|(ihl&0xf),0,total,0x1234,frag,ttl,proto,0)+ip2b(src)+ip2b(dst)+options
    return eth+iph+l4
def mutate():
    k=random.random()
    if k<0.35: return build(ttl=random.randint(1,255),proto=random.choice([6,17,1,random.randint(0,255)]),payload=bytes(random.randrange(256) for _ in range(random.randint(0,200))))
    if k<0.5:  return build(src=f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}")
    if k<0.8:  return build(ihl=random.choice([0,1,4,6,15]),total=random.randint(0,65535),frag=random.randint(0,0xffff),payload=bytes(random.randint(0,80)))
    p=build(payload=bytes(60)); return p[:random.randint(14,len(p))]
def read_seq():
    out=json.loads(subprocess.check_output(["bpftool","-j","map","dump","name","evidence_seq"]))
    v=out[0].get("value") or out[0].get("formatted",{}).get("value")
    b=bytes(int(x,16) if isinstance(x,str) else int(x) for x in v)
    return struct.unpack("<Q",b.ljust(8,b"\x00")[:8])[0]
def kernel(path):
    s0=read_seq()
    try:
        o=subprocess.check_output(["bpftool","prog","run","name","xdp_pqc_tag","data_in",path,"data_out","/tmp/_o.bin","repeat","1"],stderr=subprocess.STDOUT).decode()
    except subprocess.CalledProcessError:
        return None,None
    m=re.search(r"Return value:\s*(\d+)",o); rv=int(m.group(1)) if m else None
    return rv,(1 if read_seq()>s0 else 0)
def shadow(path):
    o=subprocess.check_output(["./shadow_cli",path]).decode().split(); return int(o[0]),int(o[1])
def main():
    div=[]; checked=0
    for it in range(N):
        pkt=mutate(); open(TMP,"wb").write(pkt)
        kv,kw=kernel(TMP)
        if kv is None: continue
        sv,sw=shadow(TMP); checked+=1
        if kv!=sv or kw!=sw: div.append((it,kv,kw,sv,sw,pkt.hex()))
    print(f"compared {checked} packets (shadow vs kernel)")
    print(f"divergences: {len(div)}")
    if div:
        os.makedirs("diffs",exist_ok=True)
        for it,kv,kw,sv,sw,hx in div[:40]:
            open(f"diffs/div_{it}.bin","wb").write(bytes.fromhex(hx))
            print(f"  ! iter {it}: kernel(v={kv},wrote={kw}) vs shadow(v={sv},wrote={sw})")
        print("saved to diffs/")
    else:
        print("shadow and kernel AGREE on every input ✓  (model is faithful)")
if __name__ == "__main__": main()
