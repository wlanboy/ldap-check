#!/usr/bin/env bash
# Stoppt den Testserver aus ldap-testserver.sh.
set -euo pipefail
exec "$(dirname "$0")/ldap-testserver.sh" stop
