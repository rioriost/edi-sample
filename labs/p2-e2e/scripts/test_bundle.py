import gzip
import io
import json
import shutil
import subprocess
import tarfile
import unittest
import uuid

import bundle


class BundleTest(unittest.TestCase):
    def setUp(self):
        self.scratch = bundle.ROOT / f".p2-package-test-{uuid.uuid4().hex}"
        self.scratch.mkdir(mode=0o700)
        self.addCleanup(shutil.rmtree, self.scratch)
        self.guest = self.scratch / "guest"

    def run_script(self, script, ok=True):
        result = subprocess.run(
            ["/bin/bash"], input=script, capture_output=True, timeout=15, check=False,
        )
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        self.assertLessEqual(len(script), bundle.MAX_SCRIPT_BYTES)
        if not ok:
            self.assertIn(b"P2_BUNDLE_FAIL", result.stderr)

    def test_roundtrip_exact_bytes_and_safe_retries(self):
        output = self.scratch / "output"
        plan = bundle.build(bundle.ROOT, output)
        archive = (output / "bundle.tar.gz").read_bytes()
        self.assertEqual(json.loads((output / "plan.json").read_bytes()), plan)
        self.assertEqual(bundle.archive_source(bundle.ROOT)[0], archive)
        self.assertEqual(bundle.sha256(archive), plan["archive"]["sha256"])
        self.assertEqual(list(bundle.render_scripts(archive)), [item["name"] for item in plan["scripts"]])
        for item in plan["scripts"]:
            script = (output / item["name"]).read_bytes()
            self.assertEqual(bundle.sha256(script), item["sha256"])
            self.assertEqual(len(script), item["bytes"])
        *chunks, assemble = bundle.render_scripts(archive, self.guest).values()
        self.assertGreater(len(chunks), 1)
        self.run_script(chunks[1], ok=False)
        self.run_script(assemble, ok=False)
        stage = self.guest / plan["archive"]["sha256"]
        workspace = stage / "workspace"
        self.assertFalse(workspace.exists())
        part = stage / "chunks" / ".0001.part"
        part.write_bytes(b"interrupted upload")
        part.chmod(0o600)
        self.run_script(chunks[0])
        self.run_script(chunks[0])
        for script in chunks[1:]:
            self.run_script(script)
        first = stage / "chunks" / "0001.bin"
        original_chunk = first.read_bytes()
        first.write_bytes(b"!" + original_chunk[1:])
        self.run_script(chunks[0], ok=False)
        self.run_script(assemble, ok=False)
        self.assertFalse(workspace.exists())
        first.write_bytes(original_chunk)
        partial = stage / ".assembling"
        partial.mkdir(mode=0o700)
        (partial / "interrupted").touch()
        self.run_script(assemble)
        self.run_script(assemble)
        self.assertEqual(
            {str(path.relative_to(workspace)) for path in workspace.rglob("*") if path.is_file()},
            {*bundle.SOURCE_FILES, bundle.MANIFEST},
        )
        for name in bundle.SOURCE_FILES:
            self.assertEqual((workspace / name).read_bytes(), (bundle.ROOT / name).read_bytes())
        deploy_state = workspace / "preserve-bytes"
        deploy_state.write_bytes(b"fixture")
        self.run_script(assemble)
        self.assertEqual(deploy_state.read_bytes(), b"fixture")
        (workspace / "Cargo.toml").write_bytes(b"changed")
        self.run_script(assemble, ok=False)

    def test_member_outside_allowlist_never_extracts(self):
        for path, kind in (
            ("../escape", tarfile.REGTYPE),
            ("test-secret.env", tarfile.REGTYPE),
            ("Cargo.toml", tarfile.SYMTYPE),
        ):
            with self.subTest(path=path, kind=kind):
                raw = io.BytesIO()
                with tarfile.open(fileobj=raw, mode="w") as tar:
                    member = tarfile.TarInfo(path)
                    member.type, member.mode = kind, 0o600
                    if kind == tarfile.SYMTYPE:
                        member.linkname = "/etc/passwd"
                    tar.addfile(member)
                archive = gzip.compress(raw.getvalue(), mtime=0)
                chunk, assemble = bundle.render_scripts(archive, self.guest).values()
                self.run_script(chunk)
                self.run_script(assemble, ok=False)
                self.assertFalse((self.guest / bundle.sha256(archive) / "workspace").exists())

    def test_missing_and_symlinked_source_paths_fail_closed(self):
        self.assertRaises(ValueError, bundle.read_source, self.scratch, "Cargo.toml")
        (self.scratch / "Cargo.toml").symlink_to(bundle.ROOT / "Cargo.toml")
        self.assertRaises(ValueError, bundle.read_source, self.scratch, "Cargo.toml")
        (self.scratch / "src").symlink_to(bundle.ROOT / "src", target_is_directory=True)
        self.assertRaises(ValueError, bundle.read_source, self.scratch, "src/lib.rs")


if __name__ == "__main__":
    unittest.main()
