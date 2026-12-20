#!/usr/bin/env bash
set -euo pipefail
tc qdisc replace dev lo root handle 1: drr
tc qdisc replace dev lo root handle 2: pie
tc qdisc del dev lo root
echo "root DRR and PIE qdisc controls passed"
