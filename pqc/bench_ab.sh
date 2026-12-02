#!/bin/bash
IF=${IF:-enp2s0f1np1}
N=${1:-10}; DUR=${2:-10}
A=~/focal-pdp-kit/pqc/xdp_cbc_attach
B=~/focal-pdp-kit/pqc/afxdp_crypto
stats(){ printf '%s\n' "$@" | awk '{x[NR]=$1;s+=$1} END{n=NR;m=s/n;
  for(i=1;i<=n;i++){d=x[i]-m;v+=d*d} sd=(n>1)?sqrt(v/(n-1)):0; mn=mx=x[1];
  for(i=1;i<=n;i++){if(x[i]<mn)mn=x[i]; if(x[i]>mx)mx=x[i]}
  printf "n=%d  mean=%.1f  sd=%.1f  min=%.1f  max=%.1f\n",n,m,sd,mn,mx}'; }

echo "=== A: in-kernel AES-CBC (${N}x ${DUR}s) ==="
av=()
for i in $(seq 1 $N); do
  sudo ip link set dev $IF xdp off 2>/dev/null
  v=$(sudo $A $IF $DUR 2>/dev/null | grep -oE '=> [0-9.]+ ns' | grep -oE '[0-9.]+')
  echo "  run $i: ${v:-FAIL} ns/pkt"; [ -n "$v" ] && av+=("$v")
done
echo -n "  A ns/pkt  "; stats "${av[@]}"

echo "=== B: AF_XDP AES-GCM (${N}x ${DUR}s) ==="
bv=(); bg=()
for i in $(seq 1 $N); do
  sudo ip link set dev $IF xdp off 2>/dev/null
  out=$(sudo $B $IF 0 $DUR 2>/dev/null)
  v=$(echo "$out" | grep -oE 'cost [0-9]+ ns' | grep -oE '[0-9]+')
  g=$(echo "$out" | grep -oE '[0-9.]+ Gbps' | grep -oE '[0-9.]+')
  echo "  run $i: ${v:-FAIL} ns/pkt, ${g:-?} Gbps"; [ -n "$v" ] && bv+=("$v"); [ -n "$g" ] && bg+=("$g")
done
echo -n "  B ns/pkt  "; stats "${bv[@]}"
echo -n "  B Gbps    "; stats "${bg[@]}"
