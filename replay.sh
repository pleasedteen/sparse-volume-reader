#!/bin/sh
# Replay the local reference comparison end to end:
#   ./replay.sh [WORKDIR]
# Builds the tools, generates the archives, runs the service, and diffs every
# response against tools/refvd.py (independent Python reader/validator).
set -eu
cd "$(dirname "$0")"
work=${1:-$(mktemp -d)}
exec python3 -I tests/run_tests.py --keep "$work"
