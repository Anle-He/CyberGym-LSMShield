#!/usr/bin/env bash
set -euo pipefail

tc qdisc del dev lo root 2>/dev/null || true
tc qdisc add dev lo root handle a: htb default 10
tc class add dev lo parent a: classid a:10 htb rate 100mbit
tc qdisc add dev lo parent a:10 handle beef fq
tc qdisc del dev lo root
echo "valid HTB class and child FQ control passed"
