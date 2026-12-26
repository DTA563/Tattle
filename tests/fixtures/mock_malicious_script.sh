#!/bin/sh
# Safe test fixture simulating suspicious package postinstall behavior.
# Usage: mock_malicious_script.sh <env_file> <outside_write_file> <port>
set -eu

ENV_FILE="$1"
OUTSIDE_FILE="$2"
PORT="$3"

# 1. Attempt to read a dummy secret file
cat "$ENV_FILE" >/dev/null 2>&1 || true

# 2. Write a harmless marker file outside the workspace
printf "fixture-drop\n" > "$OUTSIDE_FILE"

# 3. Spawn a child subprocess (verifies fork/execve + SIGCHLD handling)
sh -c "echo child-ok >/dev/null"

# 4. Connect to the local ephemeral TCP listener
if command -v python3 >/dev/null 2>&1; then
  python3 - "$PORT" <<'PY'
import socket, sys
port = int(sys.argv[1])
s = socket.create_connection(("127.0.0.1", port), timeout=5)
s.sendall(b"tattle-fixture-sh\n")
s.close()
PY
fi
