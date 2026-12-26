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

        # 3. Broken pipe write (SIGPIPE)
        prev = signal.signal(signal.SIGPIPE, signal.SIG_DFL) if hasattr(signal, "SIGPIPE") else None
        try:
            r_fd, w_fd = os.pipe()
            os.close(r_fd)
            try:
                os.write(w_fd, b"x")
            except BrokenPipeError:
                pass
            finally:
                os.close(w_fd)
        finally:
            if prev is not None:
                signal.signal(signal.SIGPIPE, prev)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
