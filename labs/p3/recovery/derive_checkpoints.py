#!/usr/bin/env python3
"""Derive the common recovered checkpoint prefix from four independently pinned readbacks."""

import argparse
import json
from pathlib import Path
import sys

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from verify_recovery import InvalidEvidence, add_checkpoint_options, load_checkpoints, read_bytes


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("source", type=Path)
    add_checkpoint_options(parser, required=True)
    args = parser.parse_args(argv)
    try:
        result = load_checkpoints(read_bytes(args.source), args)
    except InvalidEvidence as exc:
        print(f"P3 checkpoint readbacks invalid: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError):
        print("P3 checkpoint inputs could not be read as JSON", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
