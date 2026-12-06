#!/usr/bin/env python3
"""Run the standalone Service Bus probe once, with an independent deadline."""

from pathlib import Path
import subprocess
import sys


PROBE = Path(__file__).with_name("probe.py")
WATCHDOG_SECONDS = 420


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    try:
        result = subprocess.run(
            [sys.executable, "-B", str(PROBE), "--service-bus-only", "--trace-bus-operations", *args],
            stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=WATCHDOG_SECONDS,
        )
    except subprocess.TimeoutExpired:
        reason = "DeadlineExceeded"
    except OSError:
        reason = "ProbeLaunchFailed"
    except KeyboardInterrupt:
        reason = "Interrupted"
    else:
        if result.returncode == 0:
            return 0
        reason = "ProbeFailed" if result.returncode == 1 else "UnexpectedProbeExit"
    print(f"P2_SERVICE_BUS_ONLY_NO_GO stage=watchdog reason={reason}", flush=True)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
