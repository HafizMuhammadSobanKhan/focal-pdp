#!/bin/bash
I=./ev_inject; V="python3 scripts/verify_evidence.py"
echo "### A torn-read (seq 300, commit!=seq) -> expect TORN flagged"
$I fill 500 >/dev/null; $I torn 300 >/dev/null; $V
echo; echo "### B live concurrency: append-writer running while verifying -> expect all OK"
$I fill 1200 >/dev/null
( for i in $(seq 1 150); do $I append 8 >/dev/null; done ) & BG=$!
for i in $(seq 1 8); do $V | grep RESULT; done
wait $BG
echo "final: $($V | grep RESULT)"
