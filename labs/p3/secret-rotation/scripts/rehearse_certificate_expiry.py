#!/usr/bin/env python3
"""Rehearse expiry observation across a synthetic rotation on one mTLS loopback socket."""

import hashlib
import importlib.util
import json
import resource
import ssl
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path


def load_sibling(name):
    path = Path(__file__).resolve().with_name(f"{name}.py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cert = load_sibling("probe_certificate")
expiry = load_sibling("check_certificate_expiry")
MAX_TIMEOUT = 10
WARN_DAYS = 1


@dataclass(frozen=True)
class Observation:
    der: bytes
    observed_at: datetime


def validate_timeout(seconds):
    if not 0 < seconds <= MAX_TIMEOUT:
        raise expiry.InvalidEvidence("invalid_timeout")


def observe(receiver, listener, identity, expected_pin, *, timeout):
    expiry.validate_pin(expected_pin)
    validate_timeout(timeout)
    observation = None

    def verify_server(der):
        nonlocal observation
        expiry.verify_leaf_pin(der, expected_pin)
        observation = Observation(der, datetime.now(UTC).replace(microsecond=0))

    try:
        accepted = receiver.exchange(listener, identity, timeout=timeout, verify_server=verify_server)
    except ssl.SSLCertVerificationError:
        raise expiry.InvalidEvidence("tls_verification_failed") from None
    except TimeoutError:
        raise expiry.InvalidEvidence("observation_timeout") from None
    except (OSError, cert.probe.Failure):
        raise expiry.InvalidEvidence("observation_failed") from None
    # TLS 1.3 can expose a server leaf before the client certificate is accepted.
    if not accepted or observation is None:
        raise expiry.InvalidEvidence("mtls_not_accepted")
    return observation


def evaluate_observation(observation, expected_pin, *, as_of=None):
    return expiry.evaluate(lambda: observation.der, expected_pin, observation.observed_at,
                           as_of=as_of, warn_days=WARN_DAYS)


def rehearse(timeout):
    ca = cert.fixture_ca()
    client = cert.leaf(ca, "EDI-P3-Synthetic-Observer")
    allowed_client = cert.package(client, ca.pem)
    versions = {
        "baseline": cert.leaf(ca, "EDI-P3-Synthetic-Receiver", server=True, days=1),
        "rotated": cert.leaf(ca, "EDI-P3-Synthetic-Receiver", server=True),
    }
    # The issuance side supplies the pins before either leaf is presented.
    pins = {label: hashlib.sha256(expiry.pem_to_der(identity.pem)).hexdigest()
            for label, identity in versions.items()}
    if pins["baseline"] == pins["rotated"]:
        raise expiry.InvalidEvidence("rotation_not_distinct")

    with cert.Receiver.listener() as listener:
        ip, port = listener.getsockname()
        proof = {"ip": ip, "port": port, "server_name": cert.SERVER_NAME}
        for label, expected_status in (("baseline", "NEAR"), ("rotated", "OK")):
            receiver = cert.Receiver(ca.pem, versions[label], allowed_client)
            observation = observe(receiver, listener, client, pins[label], timeout=timeout)
            status, _, not_after = evaluate_observation(observation, pins[label])
            if status != expected_status:
                raise expiry.InvalidEvidence("unexpected_expiry")
            proof[label] = {"status": status, "not_after": expiry.format_utc(not_after),
                            "observed_at": expiry.format_utc(observation.observed_at), "sha256": pins[label]}
    return proof


def main(argv=None):
    parser = expiry.EvidenceParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--timeout-seconds", required=True, type=float,
                        help=f"Total TLS exchange timeout, greater than 0 and at most {MAX_TIMEOUT} seconds")
    try:
        args = parser.parse_args(argv)
        validate_timeout(args.timeout_seconds)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        proof = rehearse(args.timeout_seconds)
    except expiry.InvalidEvidence as failure:
        print(f"{expiry.MARKER}_INVALID {failure}", file=sys.stderr)
        return 3
    except (Exception, KeyboardInterrupt):
        print(f"{expiry.MARKER}_INVALID fixture_failed", file=sys.stderr)
        return 3
    print("P3_CERTIFICATE_ROTATION_EXPIRY_OK " + json.dumps(proof, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
