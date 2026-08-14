#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p bin
odin build gui -out:bin/valoric -collection:vo=. -collection:rl=./vendor
