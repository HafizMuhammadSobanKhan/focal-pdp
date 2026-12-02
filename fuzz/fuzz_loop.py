#!/usr/bin/env python3
# Dumb mutation fuzzer: flip/truncate the seed packet, run each through the
# XDP program, flag ABORTED / DROP / runner-error as interesting.
import subprocess, json, sys, struct, re, random, os

SEED, TMP = "seed.bin", "/tmp/_fuzz_pkt.bin"
N = int(sys.argv[1]) if len(sys.argv) > 1 else 300

def read_seq():
    out = json.loads(subprocess.check_output(["bpftool","-j","map","dump","name","evidence_seq"]))
    val = out[0].get("value") or out[0].get("formatted",{}).get("value")
    b = bytes(int(x,16) if isinstance(x,str) else int(x) for x in val)
    return struct.unpack("<Q", b.ljust(8,b"\x00")[:8])[0]

def run(path):
    try:
        out = subprocess.check_output(["bpftool","prog","run","name","xdp_pqc_tag",
            "data_in",path,"data_out","/tmp/_out.bin","repeat","1"],
            stderr=subprocess.STDOUT).decode()
    except subprocess.CalledProcessError as e:
        return None, e.output.decode(errors="replace")
    m = re.search(r"Return value:\s*(\d+)", out)
    return (int(m.group(1)) if m else None), out

def mutate(data):
    b = bytearray(data)
    for _ in range(random.randint(1,8)):
        b[random.randrange(len(b))] = random.randrange(256)
    if random.random() < 0.25 and len(b) > 14:
        b = b[:random.randrange(1, len(b))]
    return bytes(b)

def main():
    base = open(SEED,"rb").read()
    counts, interesting = {}, []
    for it in range(N):
        pkt = mutate(base); open(TMP,"wb").write(pkt)
        s0 = read_seq(); rv, raw = run(TMP); s1 = read_seq()
        counts[rv] = counts.get(rv,0)+1
        if rv in (0,1) or rv is None:
            interesting.append((it, rv, pkt.hex(), raw[:160]))
    verd = {0:"ABORTED",1:"DROP",2:"PASS",3:"TX",4:"REDIRECT",None:"RUNNER-ERROR"}
    print(f"ran {N} mutated packets")
    for k in sorted(counts, key=lambda x:(x is None, x)):
        print(f"  {verd.get(k,'?'):12}: {counts[k]}")
    print(f"interesting inputs: {len(interesting)}")
    if interesting:
        os.makedirs("findings", exist_ok=True)
        for it, rv, hx, raw in interesting[:30]:
            open(f"findings/case_{it}_rv{rv}.bin","wb").write(bytes.fromhex(hx))
        print("saved to findings/")

if __name__ == "__main__":
    main()
