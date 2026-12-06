#!/usr/bin/env python3
"""Check expiry of an independently pinned public X.509 leaf, offline."""

import argparse
import base64
import binascii
import hashlib
import hmac
import os
import re
import ssl
import stat
import subprocess
import sys
from datetime import UTC, datetime

PEM_LIMIT = 32_768
PEM_CERT = re.compile(
    rb"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END CERTIFICATE-----"
)
UTC_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
MARKER = "P3_CERTIFICATE_EXPIRY"


class InvalidEvidence(Exception):
    pass


class EvidenceParser(argparse.ArgumentParser):
    def error(self, _message):
        raise InvalidEvidence("invalid_arguments")


def utc_stamp(value):
    if not UTC_STAMP.fullmatch(value):
        raise ValueError
    return datetime.fromisoformat(value)


def format_utc(value):
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def read_pem(path):
    try:
        # Reject non-files without blocking on an accidental FIFO.
        with open(path, "rb", opener=lambda name, flags: os.open(name, flags | os.O_NONBLOCK)) as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise InvalidEvidence("unreadable_certificate")
            return handle.read(PEM_LIMIT + 1)
    except OSError:
        raise InvalidEvidence("unreadable_certificate") from None


def openssl_x509(der, *args):
    try:
        return subprocess.run(
            ["openssl", "x509", "-inform", "DER", *args], input=der,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=8,
            env={"LC_ALL": "C", "OPENSSL_CONF": os.devnull, "PATH": os.environ.get("PATH", os.defpath)},
        ).stdout
    except subprocess.CalledProcessError:
        raise InvalidEvidence("malformed_certificate") from None
    except (OSError, subprocess.TimeoutExpired):
        raise InvalidEvidence("openssl_unavailable") from None


def pem_to_der(pem):
    match = PEM_CERT.fullmatch(pem.strip()) if len(pem) <= PEM_LIMIT else None
    if not match:
        raise InvalidEvidence("malformed_certificate")
    try:
        return base64.b64decode(b"".join(match[1].split()), validate=True)
    except binascii.Error:
        raise InvalidEvidence("malformed_certificate") from None


def validate_pin(expected_pin):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_pin):
        raise InvalidEvidence("invalid_pin")


def verify_leaf_pin(der, expected_pin):
    if not der or len(der) > PEM_LIMIT:
        raise InvalidEvidence("malformed_certificate")
    if not hmac.compare_digest(hashlib.sha256(der).hexdigest(), expected_pin.lower()):
        raise InvalidEvidence("pin_mismatch")


def pinned_leaf_dates(der, expected_pin):
    verify_leaf_pin(der, expected_pin)
    # OpenSSL can parse the first DER object and ignore trailing bytes.
    if openssl_x509(der, "-outform", "DER") != der:
        raise InvalidEvidence("malformed_certificate")

    fields = openssl_x509(der, "-noout", "-startdate", "-enddate", "-ext", "basicConstraints")
    try:
        before, after, *constraints = fields.decode("ascii").splitlines()
        if not (before.startswith("notBefore=") and after.startswith("notAfter=")):
            raise ValueError
        not_before = datetime.fromtimestamp(ssl.cert_time_to_seconds(before.removeprefix("notBefore=")), UTC)
        not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(after.removeprefix("notAfter=")), UTC)
    except (ValueError, OverflowError, OSError):
        raise InvalidEvidence("malformed_certificate") from None
    if (
        len(constraints) != 2
        or constraints[0].strip().removesuffix(" critical") != "X509v3 Basic Constraints:"
        or constraints[1].strip() != "CA:FALSE"
    ):
        raise InvalidEvidence("not_a_leaf")
    return not_before, not_after


def evaluate(load_der, expected_pin, observed_at, *, as_of=None, warn_days=30, max_age_hours=24):
    if warn_days < 1 or max_age_hours < 1:
        raise InvalidEvidence("invalid_arguments")
    validate_pin(expected_pin)
    as_of = as_of or datetime.now(UTC).replace(microsecond=0)
    if observed_at > as_of:
        raise InvalidEvidence("future_observation")
    if (as_of - observed_at).total_seconds() > max_age_hours * 3_600:
        raise InvalidEvidence("stale_observation")
    not_before, not_after = pinned_leaf_dates(load_der(), expected_pin)
    if not_after <= not_before or observed_at < not_before:
        raise InvalidEvidence("unusable_validity")

    remaining = (not_after - as_of).total_seconds()
    if remaining <= 0:
        return "OVERDUE", 2, not_after
    if remaining <= warn_days * 86_400:
        return "NEAR", 1, not_after
    return "OK", 0, not_after


def main(argv=None):
    parser = EvidenceParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("certificate", help="Path to one public PEM leaf (CA:FALSE)")
    parser.add_argument("--expected-sha256", required=True, help="Independently trusted DER SHA-256, 64 hex digits")
    parser.add_argument("--observed-at", required=True, type=utc_stamp, help="Capture time: YYYY-MM-DDTHH:MM:SSZ")
    parser.add_argument("--as-of", type=utc_stamp, help="Replay time in UTC (default: current UTC)")
    parser.add_argument("--warn-days", type=int, default=30, help="Warning window in 24-hour days (default: 30)")
    parser.add_argument("--max-age-hours", type=int, default=24, help="Maximum capture age (default: 24 hours)")
    try:
        args = parser.parse_args(argv)
        status, code, not_after = evaluate(
            lambda: pem_to_der(read_pem(args.certificate)), args.expected_sha256, args.observed_at,
            as_of=args.as_of, warn_days=args.warn_days, max_age_hours=args.max_age_hours,
        )
    except InvalidEvidence as failure:
        print(f"{MARKER}_INVALID {failure}", file=sys.stderr)
        return 3

    print(f"{MARKER}_{status} not_after={format_utc(not_after)}")
    return code


if __name__ == "__main__":
    sys.exit(main())
