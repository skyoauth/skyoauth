#!/usr/bin/env bash
# Stops the environment `up.sh` started, with its volumes.
set -euo pipefail
docker rm --force --volumes "${SKYOAUTH_K3S_NAME:-skyoauth-k3s}" >/dev/null
