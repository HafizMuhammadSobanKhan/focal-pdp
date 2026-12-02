#!/usr/bin/env python3
# Build a valid Ethernet + IPv4 + UDP packet to feed the XDP program.
import struct, sys

def ip2b(s): return bytes(int(x) for x in s.split("."))

def build(src="10.10.0.1", dst="10.10.0.2", out="seed.bin"):
    eth = bytes.fromhex("aabbccddee01") + bytes.fromhex("aabbccddee02") + struct.pack("!H", 0x0800)
    payload = b"FOCAL-PDP-fuzz-seed"
    udp_len = 8 + len(payload)
    udp = struct.pack("!HHHH", 1234, 4321, udp_len, 0) + payload
    total = 20 + udp_len
    iph = struct.pack("!BBHHHBBH", 0x45, 0, total, 0x1234, 0, 64, 17, 0) + ip2b(src) + ip2b(dst)
    pkt = eth + iph + udp
    open(out, "wb").write(pkt)
    print(f"wrote {out}: {len(pkt)} bytes  src={src} dst={dst}")

if __name__ == "__main__":
    src = sys.argv[1] if len(sys.argv) > 1 else "10.10.0.1"
    out = sys.argv[2] if len(sys.argv) > 2 else "seed.bin"
    build(src=src, out=out)
