#!/usr/bin/env python3
from pathlib import Path

from scapy.all import Ether, IP, UDP, Raw, wrpcap  # type: ignore

OUT = Path(__file__).resolve().parent.parent / "out"
OUT.mkdir(parents=True, exist_ok=True)

pkts = []

# Handshake-like small packets (DSCP EF=46)
for i in range(300):
    tos = 46 << 2
    p = Ether() / IP(src="10.10.1.10", dst="10.20.1.10", tos=tos) / UDP(sport=20000 + i, dport=443) / Raw(load=b"h" * 64)
    pkts.append(p)

# Bulk packets (DSCP AF11=10)
for i in range(3000):
    tos = 10 << 2
    p = Ether() / IP(src="10.10.1.10", dst="10.20.1.10", tos=tos) / UDP(sport=30000 + (i % 1000), dport=8443) / Raw(load=b"b" * 1200)
    pkts.append(p)

# Telemetry-like sparse packets (DSCP BE=0)
for i in range(200):
    tos = 0
    p = Ether() / IP(src="10.10.1.10", dst="10.20.1.10", tos=tos) / UDP(sport=40000 + i, dport=1514) / Raw(load=b"t" * 128)
    pkts.append(p)

out_file = OUT / "synthetic_e2e_mix.pcap"
wrpcap(str(out_file), pkts)
print(f"Wrote {len(pkts)} packets to {out_file}")
