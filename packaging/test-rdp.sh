#!/usr/bin/env bash
set -euo pipefail

fixture=""
cleanup() {
    if [[ -n "$fixture" ]]; then docker stop "$fixture" >/dev/null; fi
}
trap cleanup EXIT
docker build -f packaging/rdp-fixture.Dockerfile -t cygor-test-rdp packaging

fixture=$(docker run --rm -d -p 127.0.0.1::3389 cygor-test-rdp shadow)
port=$(docker port "$fixture" 3389/tcp | cut -d: -f2)
sleep 3
python packaging/check-rdp.py native 127.0.0.1 "$port"
docker stop "$fixture" >/dev/null

fixture=$(docker run --rm -d -p 127.0.0.1::3389 cygor-test-rdp xrdp)
port=$(docker port "$fixture" 3389/tcp | cut -d: -f2)
sleep 3
CYGOR_TEST_RDP_USER=cygortest CYGOR_TEST_RDP_PASSWORD=cygor-test-only \
    python packaging/check-rdp.py external 127.0.0.1 "$port"
