#!/bin/bash
I=./ev_inject; V="python3 scripts/verify_evidence.py"
echo "### 1 normal(500) -> expect OK";                 $I fill 500   >/dev/null; $V
echo; echo "### 2 del-latest(499) -> expect DETECT 499"; $I zerorec 499 >/dev/null; $V
echo; echo "### 3 del-earliest(0) -> expect DETECT 0";   $I fill 500 >/dev/null; $I zerorec 0 >/dev/null; $V
echo; echo "### 4 del-mid(250) -> expect DETECT 250";    $I fill 500 >/dev/null; $I zerorec 250 >/dev/null; $V
echo; echo "### 5 wrap(1500) -> expect OK + aged";       $I fill 1500 >/dev/null; $V
echo; echo "### 6 wrap+del(1000) -> expect DETECT 1000"; $I zerorec 1000 >/dev/null; $V
echo; echo "### 7 field-mod(250) -> expect OK (Level-2 limit; needs Step 7)"; $I fill 500 >/dev/null; $I setmode 250 0 >/dev/null; $V
