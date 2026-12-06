#!/usr/bin/env python3
"""Extract exactly one challenge-bound SQL observation from a VM boot log."""

import argparse
import ast
from pathlib import Path
import re
import sys


LOG_LIMIT = 8 * 1024 * 1024
EARLY_MARKER = b"p3-sqldiag-early:"
RUNTIME_MARKER = b"p3-sqldiag:"
RESULT = re.compile(rb"observer-capability-observed owner-bootstrap=[01] owner-catalog=[01]"
                    rb" owner-superuser=[01] public-execute=[01] public-usage=[01]")


class MissingReceipt(ValueError):
    """The log is readable but does not yet contain this challenge."""


def _decode_log(raw):
    if len(raw) > LOG_LIMIT:
        raise ValueError("serial log exceeds limit")
    if raw.startswith((b"b'", b'b"')):
        chunks = []
        for line in raw.splitlines():
            if not line.startswith((b"b'", b'b"')):
                raise ValueError("invalid Azure CLI byte representation")
            try:
                chunk = ast.literal_eval(line.decode("ascii"))
            except (ValueError, SyntaxError, RecursionError) as exc:
                raise ValueError("invalid Azure CLI byte representation") from exc
            if type(chunk) is not bytes:
                raise ValueError("invalid Azure CLI byte representation")
            chunks.append(chunk)
        raw = b"".join(chunks)
    return raw


def check_early_baseline(raw):
    log = _decode_log(raw)
    if not log.strip() or EARLY_MARKER in log or RUNTIME_MARKER in log:
        raise ValueError("closed boot baseline must contain serial output without diagnostic receipts")


def read_receipt(raw, challenge, *, early=False):
    if not re.fullmatch(r"[a-f0-9]{32}", challenge):
        raise ValueError("invalid diagnostic challenge")
    raw = _decode_log(raw)
    pin = challenge.encode("ascii")
    observation = RUNTIME_MARKER + pin
    if early and observation in raw:
        raise ValueError("unexpected runtime observation during closed-network verification")
    prefix = EARLY_MARKER + pin if early else observation
    lines = raw.split(b"\n")
    candidates = [(i, line.removesuffix(b"\r")) for i, line in enumerate(lines) if prefix in line]
    if not candidates:
        raise MissingReceipt("expected exactly one receipt with this challenge")
    if len(candidates) != 1:
        raise ValueError("expected exactly one receipt with this challenge")
    index, line = candidates[0]
    start = prefix + b" "
    valid = line == prefix if early else line.startswith(start) and RESULT.fullmatch(line[len(start):])
    if index == len(lines) - 1 or not valid:
        raise ValueError("invalid or truncated diagnostic receipt")
    return line + b"\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--early", action="store_true", help="require the closed-network verification receipt")
    parser.add_argument("boot_log", type=Path)
    parser.add_argument("challenge")
    args = parser.parse_args()
    try:
        with args.boot_log.open("rb") as stream:
            result = read_receipt(stream.read(LOG_LIMIT + 1), args.challenge, early=args.early)
    except OSError:
        sys.exit("SQL diagnostic receipt rejected: cannot read the boot log")
    except ValueError as exc:
        sys.exit(f"SQL diagnostic receipt rejected: {exc}")
    sys.stdout.buffer.write(result)


if __name__ == "__main__":
    main()
