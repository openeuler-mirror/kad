#!/bin/bash
set -euo pipefail
# Final GNU frontend matrix; arguments are documented in run-auto.sh.
exec bash "$(dirname "$0")/run-auto.sh" "$@"
