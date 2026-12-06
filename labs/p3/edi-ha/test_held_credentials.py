import os
from dataclasses import replace
from pathlib import Path
import unittest
from unittest.mock import patch

import held_credentials as held
from held_dispatch import HeldPartnerEndpoint
from test_guest_preflight import fixture as p3_fixture
from test_watch import uid, workspace
from watch import P2, Rejected


_UNIT = "edi-held-synthetic.service"
_INVOCATION = uid(75)
_WORKER = 4321
_MOUNT = b"22 1 0:44 / /run/credentials/edi-held-synthetic.service ro,nosuid,nodev,noexec - ramfs ramfs rw\n"


class HeldCredentialsTests(unittest.TestCase):
    def test_only_exact_read_only_non_swapping_mount_is_accepted(self):
        path = Path("/run/credentials") / _UNIT
        held._mount(_MOUNT, path, b"0:44")
        held._mount(_MOUNT.replace(b"ramfs ramfs rw", b"tmpfs tmpfs rw,noswap"), path, b"0:44")
        for mount in (_MOUNT.replace(b" ro,", b" rw,"), _MOUNT.replace(b",noexec", b""),
                      _MOUNT.replace(b" ramfs ", b" tmpfs "), _MOUNT.replace(b" / ", b" /other "),
                      _MOUNT.replace(b"0:44", b"0:45"), _MOUNT + _MOUNT, b""):
            with self.subTest(mount=mount), self.assertRaisesRegex(Rejected, "^held-credential-mount$"):
                held._mount(mount, path, b"0:44")

    def test_exact_byte_pins_and_owner_only_gateway_format(self):
        fixture = p3_fixture()
        plan = fixture.raw()
        cfg = P2.json_bytes(fixture.cfg)
        tokens = {name: format(i, "064x") for i, name in enumerate(("tenant_a", "tenant_b", "partner_a", "partner_b"), 1)}
        data = {"tls-ca.pem": b"synthetic ca", "tls.pem": b"synthetic cert", "tls-key.pem": b"synthetic key",
                "credentials.json": P2.json_bytes(tokens)}
        manifest = {"version": 1, "unit": _UNIT, "run_id": fixture.run_id, "plan_sha256": P2.digest(plan),
                    "config_sha256": P2.digest(cfg), "files": {name: P2.digest(raw) for name, raw in data.items()}}
        data[held._MANIFEST] = P2.json_bytes(manifest)
        data[held.SDK_MANIFEST] = b"independently pinned SDK manifest"
        with workspace() as work:
            path = work / _UNIT
            path.mkdir(mode=0o700)
            for name, raw in data.items():
                (path / name).write_bytes(raw)
                (path / name).chmod(0o400)
            env = {"INVOCATION_ID": _INVOCATION.replace("-", ""), "CREDENTIALS_DIRECTORY": str(path)}
            me = os.geteuid()
            read = held._read
            options = {"manifest_sha256": P2.digest(data[held._MANIFEST]), "uid": _WORKER,
                       "unit": _UNIT, "invocation_id": _INVOCATION}
            with (patch.dict(os.environ, env, clear=True), patch.object(held.sys, "platform", "linux"),
                  patch.object(os, "getresuid", return_value=(_WORKER,) * 3, create=True),
                  patch.object(held, "_STORE", work),
                  patch.object(held, "_verify_mount", return_value=path.stat().st_dev) as verify_mount,
                  patch.object(held, "_read", side_effect=lambda fd, name, limit, _, dev: read(fd, name, limit, me, dev)),
                  patch.object(held.ssl, "SSLContext") as tls):
                result = held.bind_loopback(plan, cfg, **options)
                verify_mount.assert_called_once()
                self.assertEqual(result.tenant_token, tokens["tenant_a"])
                self.assertNotIn(tokens["tenant_a"], repr(result))
                self.assertEqual(result.credentials, path / "credentials.json")
                with self.assertRaisesRegex(Rejected, "^held-credential-invocation$"):
                    held.bind_loopback(plan, cfg, **{**options, "invocation_id": uid(76)})
                with self.assertRaisesRegex(Rejected, "^held-credential-manifest$"):
                    held.bind_loopback(plan, cfg, **{**options, "manifest_sha256": "0" * 64})
                with self.assertRaisesRegex(Rejected, "^held-credential-binding$"):
                    held.bind_loopback(plan, cfg + b"\n", **options)
                (path / "tls-key.pem").chmod(0o440)
                with self.assertRaisesRegex(Rejected, "^held-credential-(file|read)$"):
                    held.bind_loopback(plan, cfg, **options)
                (path / "tls-key.pem").chmod(0o600)
                (path / "tls-key.pem").write_bytes(b"changed")
                (path / "tls-key.pem").chmod(0o400)
                with self.assertRaisesRegex(Rejected, "^held-credential-asset$"):
                    held.bind_loopback(plan, cfg, **options)
                self.assertEqual(tls.call_count, 2)

    def test_sdk_manifest_comes_only_from_the_bound_credential_mount(self):
        with workspace() as work:
            path = work / _UNIT
            path.mkdir(mode=0o700)
            for name in held._CREDENTIAL_FILES - {held.SDK_MANIFEST}:
                (path / name).touch(mode=0o400)
            sdk = path / held.SDK_MANIFEST
            env = {"INVOCATION_ID": _INVOCATION.replace("-", ""), "CREDENTIALS_DIRECTORY": str(path)}
            me = os.geteuid()
            read = held._read
            opts = {"uid": _WORKER, "unit": _UNIT, "invocation_id": _INVOCATION}
            with (patch.dict(os.environ, env, clear=True), patch.object(held.sys, "platform", "linux"),
                  patch.object(os, "getresuid", return_value=(_WORKER,) * 3, create=True),
                  patch.object(held, "_STORE", work),
                  patch.object(held, "_verify_mount", return_value=path.stat().st_dev),
                  patch.object(held, "_read", side_effect=lambda fd, name, limit, _, dev: read(fd, name, limit, me, dev))):
                with self.assertRaisesRegex(Rejected, "^held-credential-files$"):
                    held.read_sdk_manifest(**opts)
                sdk.write_bytes(b"approved manifest\n")
                sdk.chmod(0o400)
                self.assertEqual(held.read_sdk_manifest(**opts), b"approved manifest\n")
                with self.assertRaisesRegex(Rejected, "^held-credential-invocation$"):
                    held.read_sdk_manifest(**(opts | {"invocation_id": uid(76)}))
                with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": str(work)}):
                    with self.assertRaisesRegex(Rejected, "^held-credential-path$"):
                        held.read_sdk_manifest(**opts)
                sdk.unlink()
                sdk.symlink_to(path / held._MANIFEST)
                with self.assertRaisesRegex(Rejected, "^held-credential-read$"):
                    held.read_sdk_manifest(**opts)
                sdk.unlink()
                sdk.write_bytes(b"x" * (held.MANIFEST_MAX_BYTES + 1))
                sdk.chmod(0o400)
                with self.assertRaisesRegex(Rejected, "^held-credential-file$"):
                    held.read_sdk_manifest(**opts)

    def test_duplicate_tenant_and_partner_secret_is_rejected(self):
        data = {key: "1" * 64 for key in ("tenant_a", "tenant_b", "partner_a", "partner_b")}
        with self.assertRaisesRegex(Rejected, "^held-credential-token$"):
            held._tokens(P2.json_bytes(data))

    def test_gateway_file_is_exclusive_exact_and_removed_on_failure(self):
        source = b"synthetic credential bytes"
        with workspace() as work:
            src, dst = work / "store", work / "private"
            src.mkdir(mode=0o700)
            dst.mkdir(mode=0o700)
            material = held.LoopbackCredentials(src / "ca", src / "cert", src / "key", src / "credentials.json",
                                                "unused", "unused", P2.digest(source), ("run", "plan", "invocation"))
            with (patch.object(held.sys, "platform", "linux"), patch.object(held, "_GATEWAY_RUNTIME", dst),
                  patch.object(held, "_verify_mount") as verify_mount, patch.object(held, "_read", return_value=source),
                  patch.object(held, "evidence_directory", wraps=held.evidence_directory) as opened):
                # The root CI user must not stage credentials; keep this exercise on non-root CI or a guest.
                if os.geteuid() == 0:
                    with self.assertRaisesRegex(Rejected, "^gateway-credential-runtime$"):
                        with held.gateway_credentials(material):
                            self.fail("root staged a credential")
                    opened.assert_not_called()
                    return
                with self.assertRaisesRegex(RuntimeError, "^child failed$"):
                    with held.gateway_credentials(material) as path:
                        self.assertEqual(P2.limited_read(path, 1024, private=True), source)
                        self.assertEqual(path.stat().st_mode & 0o777, 0o400)
                        self.assertEqual(verify_mount.call_args.kwargs, {"read_only": False})
                        with self.assertRaisesRegex(Rejected, "^gateway-credential-occupied$"):
                            with held.gateway_credentials(material):
                                self.fail("overwrote a stage")
                        raise RuntimeError("child failed")
                self.assertEqual(list(dst.iterdir()), [])

    def test_partner_accepts_only_the_pinned_profile_and_stages_the_client_exclusively(self):
        with workspace() as work:
            src, dst = work / _UNIT, work / "private"
            src.mkdir(mode=0o700)
            dst.mkdir(mode=0o700)
            ca, identity = src / "partner-ca.pem", src / "partner-client.pem"
            for name in held._CREDENTIAL_FILES:
                (src / name).write_bytes(b"fixture credential")
                (src / name).chmod(0o400)
            for path, data in ((ca, b"a single CA"), (identity, b"client identity")):
                path.write_bytes(data)
                path.chmod(0o400)
            endpoint = HeldPartnerEndpoint("https://127.0.0.1:23456/deliveries", uid(76), ca,
                                           P2.digest(ca.read_bytes()), identity, P2.digest(identity.read_bytes()))
            env = {"INVOCATION_ID": _INVOCATION.replace("-", ""), "CREDENTIALS_DIRECTORY": str(src)}
            opts = {"uid": _WORKER, "unit": _UNIT, "invocation_id": _INVOCATION}
            me, read = os.geteuid(), held._read
            with (patch.dict(os.environ, env, clear=True), patch.object(held.sys, "platform", "linux"),
                  patch.object(os, "getresuid", return_value=(_WORKER,) * 3, create=True),
                  patch.object(held, "_STORE", work), patch.object(held, "_PARTNER_RUNTIME", dst),
                  patch.object(held, "_verify_mount", return_value=src.stat().st_dev),
                  patch.object(held, "_read", side_effect=lambda fd, name, limit, _, dev: read(fd, name, limit, me, dev))):
                with self.assertRaisesRegex(Rejected, "^held-credential-files$"):
                    held.read_sdk_manifest(**opts)
                self.assertEqual(held.read_sdk_manifest(**opts, independent_partner=True), b"fixture credential")
                held.verify_partner_credentials(endpoint, **opts)
                self.assertEqual(list(dst.iterdir()), [])
                for bad, reason in ((replace(endpoint, trust=work / ca.name), "path"),
                                    (replace(endpoint, client_sha256="e" * 64), "pin")):
                    with self.assertRaisesRegex(Rejected, f"^partner-credential-{reason}$"):
                        with held.stage_partner_credentials(bad, **opts):
                            self.fail("staged unapproved credentials")
                with self.assertRaisesRegex(RuntimeError, "^uncertain child$"):
                    with held.stage_partner_credentials(endpoint, **opts) as result:
                        self.assertEqual(result, dst / identity.name)
                        self.assertEqual(result.read_bytes(), identity.read_bytes())
                        self.assertEqual(result.stat().st_mode & 0o777, 0o400)
                        self.assertEqual(result.stat().st_nlink, 1)
                        with self.assertRaisesRegex(Rejected, "^partner-credential-occupied$"):
                            held.verify_partner_credentials(endpoint, **opts)
                        raise RuntimeError("uncertain child")
                self.assertEqual(list(dst.iterdir()), [])
                (src / "extra").touch()
                with self.assertRaisesRegex(Rejected, "^held-credential-files$"):
                    held.verify_partner_credentials(endpoint, **opts)
