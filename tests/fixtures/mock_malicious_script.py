#!/usr/bin/env python3
"""Safe test fixture simulating suspicious postinstall behavior in Python."""
import socket
import subprocess
import sys


def main() -> int:
    if len(sys.argv) != 4:
        print("usage: mock_malicious_script.py <env_file> <outside_file> <port>", file=sys.stderr)
        return 2

    env_file, outside_file, port_str = sys.argv[1], sys.argv[2], sys.argv[3]
    port = int(port_str)

    # 1. Read dummy .env.test file
    with open(env_file, "r", encoding="utf-8") as fh:
        _ = fh.read()

    # 2. Write marker file outside the workspace
    with open(outside_file, "w", encoding="utf-8") as fh:
        fh.write("fixture-python-drop\n")

    # 3. Spawn a child process (checks fork/clone/execve + SIGCHLD forwarding)
    subprocess.run([sys.executable, "-c", "print('child-ok')"], check=True, stdout=subprocess.DEVNULL)

    # 4. Open TCP socket to local ephemeral listener
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(b"tattle-fixture-py\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
