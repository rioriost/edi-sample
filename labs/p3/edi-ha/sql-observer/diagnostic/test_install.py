import ast
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from guest import guest, install
import prepare_install


class InstallerTests(unittest.TestCase):
    def test_bounded_media_round_trips_the_reviewed_sources(self):
        scope, ca, challenge = b"{}", b"fixture", "a" * 32
        pins = prepare_install.sha256(scope), prepare_install.sha256(ca)
        media = prepare_install.render(scope, ca, *pins, "20.194.180.116", challenge)
        self.assertLessEqual(len(media), prepare_install.MAX_SCRIPT)
        script = ast.parse(media.split(b"\n", 4)[-1].removesuffix(b"PY_SQL_INSTALL\n"))
        payload = ast.literal_eval(script.body[-1].exc.args[0].args[0])
        assets = install.decode_assets(payload["assets"])
        self.assertEqual(assets["guest.py"], (prepare_install.GUEST / "guest.py").read_bytes())
        self.assertEqual((assets["scope.json"], assets["ca.pem"]), (scope, ca))
        self.assertEqual({row["name"] for row in payload["packages"]}, {"postgresql-client-16", "libpq5"})
        self.assertEqual({entry["name"]: (int(entry["mode"], 8), entry["bytes"], entry["sha256"])
                          for row in payload["packages"] for entry in [row["runtime"]]}, guest.CLIENT_FILES)

    def test_renderer_rejects_bad_pins_and_nonunicast_mirror(self):
        scope, ca, challenge = b"{}", b"fixture", "a" * 32
        pins = prepare_install.sha256(scope), prepare_install.sha256(ca)
        for mirror in ("127.0.0.1", "224.0.0.1", "20.194.180.116\n", "[::1]"):
            with self.subTest(mirror=mirror), self.assertRaises(ValueError):
                prepare_install.render(scope, ca, *pins, mirror, challenge)
        with self.assertRaises(ValueError):
            prepare_install.render(scope, ca, pins[0], "0" * 64, "20.194.180.116", challenge)

    def test_loader_refuses_system_libpq_and_missing_base_libraries(self):
        rows = json.loads((prepare_install.GUEST / "client-packages.json").read_bytes())
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            for name in guest.CLIENT_FILES:
                (directory / name).touch()
            local = f"\tlibpq.so.5 => {directory}/libpq.so.5 (0x123)\n".encode()
            for output, status in (
                (b"\tlibpq.so.5 => /usr/lib/x86_64-linux-gnu/libpq.so.5 (0x123)\n", 0),
                (local + b"\tlibedit.so.2 => not found\n", 0), (local, 127),
            ):
                with (self.subTest(output=output, status=status),
                      patch.object(install, "check_directory"), patch.object(install, "client_bytes"),
                      patch.object(install, "command", return_value=subprocess.CompletedProcess(
                          (), status, output, b"")) as cmd,
                      self.assertRaisesRegex(install.Rejected, "^client-loader$")):
                    install.check_client(directory, rows)
                cmd.assert_called_once_with(install.LOADER, "--library-path", work, "--list",
                                            str(directory / "psql"), check=False)

    def test_equal_size_corruption_is_rejected_before_package_metadata(self):
        rows = json.loads((prepare_install.GUEST / "client-packages.json").read_bytes())
        row = rows[-1]
        with tempfile.TemporaryDirectory() as work, patch.object(install, "command") as cmd:
            file = Path(work) / "tampered.deb"
            file.write_bytes(b"x" * row["bytes"])
            with self.assertRaisesRegex(install.Rejected, "^package-digest$"):
                install.verify_package(row, file)
        cmd.assert_not_called()


if __name__ == "__main__":
    unittest.main()
