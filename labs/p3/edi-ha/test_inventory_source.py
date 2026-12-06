"""Round-trip and rejection checks for local inventory source envelopes."""

import base64
import unittest

import inventory
from inventory_source import SOURCE_LIMIT, decode_source, encode_source
from p2_evidence import P2
import watch


BINDING = {
    "plan_sha256": P2.digest(b"plan"), "phase": "ready",
    "fence_epoch": "12345678-9abc-4def-8123-456789abcdef", "kind": "sql",
}


def metadata(artifact, **changes):
    return {
        "observer_id": "abcdef01-2345-4678-9abc-def012345678",
        "scope": {"nested": {"value": "\N{SNOWMAN}"}},
        "captured_at": "2026-11-30T06:27:38.164000Z",
        "sha256": P2.digest(artifact),
        **changes,
    }


def wire(artifact, fields=None, **changes):
    return P2.json_bytes({
        "version": 1, **BINDING,
        "source": metadata(artifact) if fields is None else fields,
        "artifact_b64": base64.b64encode(artifact).decode("ascii"), **changes,
    })


class InventorySourceTests(unittest.TestCase):
    def rejected(self):
        return self.assertRaisesRegex(watch.Rejected, "^inventory-source$")

    def test_round_trip_preserves_bytes_and_manifest_metadata(self):
        artifact = b"\x00\xff\n"
        source = metadata(artifact)
        for kind in inventory.FILES:
            for phase in ("ready", "final"):
                with self.subTest(kind=kind, phase=phase):
                    binding = {**BINDING, "kind": kind, "phase": phase}
                    raw = encode_source(**binding, source=dict(reversed(source.items())), artifact=artifact)
                    self.assertEqual(raw, wire(artifact, kind=kind, phase=phase))
                    self.assertEqual(decode_source(raw, **binding), (source, artifact))

    def test_each_binding_must_match_exactly(self):
        raw = wire(b"a")
        for field, value in {
            "plan_sha256": BINDING["plan_sha256"][:-1] + ("1" if BINDING["plan_sha256"].endswith("0") else "0"),
            "phase": "final",
            "fence_epoch": BINDING["fence_epoch"][:-1] + "0",
            "kind": "blob",
        }.items():
            with self.subTest(field=field), self.rejected():
                decode_source(raw, **{**BINDING, field: value})

    def test_rejects_malformed_bindings_and_metadata(self):
        for bad in (
            {"plan_sha256": "0" * 64}, {"plan_sha256": "A" * 64},
            {"phase": "preflight"}, {"fence_epoch": "00000000-0000-0000-0000-000000000000"},
            {"fence_epoch": BINDING["fence_epoch"].upper()}, {"kind": "unknown"}, {"kind": []},
        ):
            with self.subTest(bad=bad), self.rejected():
                encode_source(**{**BINDING, **bad}, source=metadata(b"a"), artifact=b"a")
        for source in (
            {}, metadata(b"a", extra="leak"), metadata(b"a", scope=[]),
            metadata(b"a", observer_id="00000000-0000-0000-0000-000000000000"),
            metadata(b"a", observer_id=metadata(b"a")["observer_id"].upper()),
            metadata(b"a", captured_at="2026-11-30T06:27:38.164Z"),
            metadata(b"a", captured_at="2026-11-30T06:27:38.164000+00:00"),
            metadata(b"a", captured_at="2026-02-30T06:27:38.164000Z"),
            metadata(b"a", sha256="0" * 64), metadata(b"b"),
        ):
            with self.subTest(source=source):
                with self.rejected():
                    encode_source(**BINDING, source=source, artifact=b"a")
                with self.rejected():
                    decode_source(wire(b"a", source), **BINDING)
        for scope in ({"invalid": object()}, {1: "not a string", "1": "duplicate"}):
            with self.subTest(scope=scope), self.rejected():
                encode_source(**BINDING, source=metadata(b"a", scope=scope), artifact=b"a")

    def test_rejects_noncanonical_base64_and_json(self):
        for encoded in ("YR==", "YQ", "YQ==\n", "YQ===", "\N{SNOWMAN}", None):
            with self.subTest(encoded=encoded), self.rejected():
                decode_source(wire(b"a", artifact_b64=encoded), **BINDING)
        raw = wire(b"a")
        for malformed in (
            raw + b"\n", raw.replace(b'{"version":1', b'{ "version":1'),
            raw.replace(b'"version":1', b'"version":1,"version":1'),
            raw.replace(b'"value":"\\u2603"', b'"value":"\\u2603","value":"\\u2603"'),
            wire(b"a", version=True), wire(b"a", version=1.0), wire(b"a", extra=None),
            b"[]", b"\xff", raw.decode("ascii"),
        ):
            with self.subTest(malformed=malformed), self.rejected():
                decode_source(malformed, **BINDING)

    def test_only_journals_may_be_empty(self):
        for kind in inventory.FILES:
            binding = {**BINDING, "kind": kind}
            with self.subTest(kind=kind):
                if kind in ("dispatch", "partner"):
                    raw = encode_source(**binding, source=metadata(b""), artifact=b"")
                    self.assertEqual(decode_source(raw, **binding), (metadata(b""), b""))
                else:
                    with self.rejected():
                        encode_source(**binding, source=metadata(b""), artifact=b"")
                    with self.rejected():
                        decode_source(wire(b"", kind=kind), **binding)

    def test_exact_artifact_and_envelope_limits(self):
        artifact = b"x" * watch.MAX_INPUT
        source = metadata(artifact, scope={"pad": ""})
        source["scope"]["pad"] = "x" * (SOURCE_LIMIT - len(wire(artifact, source)))
        raw = encode_source(**BINDING, source=source, artifact=artifact)
        self.assertEqual(len(raw), SOURCE_LIMIT)
        self.assertEqual(decode_source(raw, **BINDING), (source, artifact))

        source["scope"]["pad"] += "x"
        with self.rejected():
            encode_source(**BINDING, source=source, artifact=artifact)
        with self.rejected():
            decode_source(wire(artifact, source), **BINDING)

        artifact += b"x"
        with self.rejected():
            encode_source(**BINDING, source=metadata(artifact), artifact=artifact)
        with self.rejected():
            decode_source(wire(artifact), **BINDING)
