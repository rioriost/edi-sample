import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path, PurePosixPath


LAB = Path(__file__).resolve().parents[1]


class FixtureBundleTests(unittest.TestCase):
    def test_guest_archive_contains_all_migrations_and_their_relative_includes(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "fixture"
            subprocess.run(
                [sys.executable, "-I", "-B", str(LAB / "scripts/make-fixture.py"), "--output", str(output)],
                capture_output=True,
                check=True,
            )
            with tarfile.open(output / "bundle.tar.gz", "r:gz") as archive:
                for migration in ("capture/001_capture.sql", "export/db/002_export_ledger.sql",
                                  "export/db/003_blob_target.sql"):
                    entry = PurePosixPath("labs/p3/audit") / migration
                    with archive.extractfile(str(entry)) as source:
                        includes = re.findall(rb"^\\ir ([a-z0-9_.]+\.sql)$", source.read(), re.MULTILINE)
                    self.assertTrue(includes)
                    for name in includes:
                        with self.subTest(migration=migration, include=name):
                            self.assertTrue(archive.getmember(str(entry.parent / name.decode("ascii"))).isfile())


if __name__ == "__main__":
    unittest.main()
