#!/usr/bin/env python3
"""Multi-threaded stress fixture verifying zero deadlocks under ptrace.

Exercises:
- 16 concurrent threads reading workspace files
- 8 child subprocesses (SIGCHLD forwarding)
- Handled broken pipe (SIGPIPE forwarding)
"""
import os
import signal
import subprocess
import sys
import tempfile
import threading


def worker(file_path: str, iterations: int, errors: list) -> None:
    try:
        for _ in range(iterations):
            with open(file_path, "r", encoding="utf-8") as fh:
                _ = fh.read()
    except Exception as exc:  # pragma: no cover
        errors.append(exc)


def main() -> int:
    with tempfile.TemporaryDirectory() as tmpdir:
        sample = os.path.join(tmpdir, "sample.txt")
        with open(sample, "w", encoding="utf-8") as fh:
            fh.write("ok\n")

        # 1. 16 concurrent threads performing rapid file reads
        errors: list = []
        threads = [
            threading.Thread(target=worker, args=(sample, 20, errors))
            for _ in range(16)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        if errors:
            raise errors[0]

        # 2. 8 sequential child subprocesses (SIGCHLD)
        for _ in range(8):
            subprocess.run(
                [sys.executable, "-c", "pass"],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

        # 3. Broken pipe write (verifies SIGPIPE forwarding without hanging)
        r_fd, w_fd = os.pipe()
        os.close(r_fd)
        try:
            os.write(w_fd, b"x")
        except BrokenPipeError:
            pass
        finally:
            os.close(w_fd)

        # Verify SIGPIPE with SIG_DFL is genuinely forwarded by ptrace to a child
        if hasattr(signal, "SIGPIPE"):
            child = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import os, signal; signal.signal(signal.SIGPIPE, signal.SIG_DFL); r, w = os.pipe(); os.close(r); os.write(w, b'x')",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            assert child.returncode == -signal.SIGPIPE, f"expected -SIGPIPE, got {child.returncode}"

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
