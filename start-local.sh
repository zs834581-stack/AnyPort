#!/bin/sh
# AnyPort local-execution start script (Linux, no Docker / no artex-runner).
#
# Usage: ./start-local.sh [extra arguments passed to artex]
#
# ARTEX_SANDBOX=off runs agent commands directly on this host as uid 10001
# instead of requiring a Docker-backed runner. The host/VM is the isolation
# boundary: there is no per-task container isolation or egress control.
# For per-task isolation use the Docker Compose install instead.
cd "$(dirname "$0")" || exit 1
export ARTEX_SANDBOX=off
exec sh ./start.sh -addr 0.0.0.0:8787 "$@"
