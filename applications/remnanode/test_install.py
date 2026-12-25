"""Pure package checks, without calling Docker, UFW, DNS or the public CA."""

import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


class InstallerTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(temp.name)
        Path("manifest").write_bytes((HERE / "manifest.yml").read_bytes())
        Path("report").write_text('{"stage":"checking"}')
        self.worker = runpy.run_path(str(HERE / "install.py"))
        self.settings = dict(self.worker["MANIFEST"]["defaults"], panel_ip="192.0.2.3")

    def test_scoped_api_and_port_conflicts(self):
        validate = self.worker["validate"]
        self.assertEqual(
            validate(dict(settings=self.settings, domain="")), ({80, 443, 2222}, set())
        )
        for change in (
            dict(tcp=[443, 2222]),
            dict(tcp=[80]),
            dict(udp=[0]),
            dict(api_port=True),
            dict(panel_ip="127.0.0.1"),
            dict(script="x"),
        ):
            with self.assertRaises((ValueError, self.worker["Stop"])):
                validate(dict(settings=dict(self.settings, **change), domain=""))

    def test_site_and_acme(self):
        cli = runpy.run_path(str(HERE / "manager.py"))
        for transport, port in (("tls", 8080), ("reality", 8443)):
            domain = "node.example.org"
            s = dict(
                self.settings,
                transport=transport,
                site=True,
                cloudflare=True,
                email="a@example.org",
            )
            tcp, _ = self.worker["validate"](dict(settings=s, domain=domain))
            self.assertIn(port, tcp)
            args = cli["parser"]().parse_args(
                [
                    "selfsteal",
                    "enable",
                    "--domain",
                    domain,
                    "--transport",
                    transport,
                    "--email",
                    s["email"],
                    "--cloudflare",
                ]
            )
            self.assertTrue(args.cloudflare)
            config = cli["nginx_config"](dict(s, domain=domain, local_port=port))
            self.assertIn("listen 127.0.0.1:" + str(port), config)
            self.assertNotIn("listen 443", config)
            self.assertIn("/.well-known/acme-challenge/", config)
            self.assertEqual("ssl_certificate " in config, transport == "reality")
            with self.assertRaises(self.worker["Stop"]):
                self.worker["validate"](
                    dict(settings=dict(s, tcp=[443, port]), domain=domain)
                )

    def test_progress_allowlist(self):
        Path("site.steps").write_text("dns\nsensitive line\nwebsite\n")
        self.worker["site_progress"]()
        report = json.loads(Path("report").read_text())
        self.assertEqual(report["stage"], "website")
        self.assertEqual(report["completed"], ["checking", "dns"])


if __name__ == "__main__":
    unittest.main()
