"""Pure package checks, without calling Docker, UFW, DNS or the public CA."""

import json
import io
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import Mock, patch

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

    def test_acme_credentials_and_rollback(self):
        manager = runpy.run_path(str(HERE / "manager.py"))
        request = manager["request_certificate"]
        path = Path("certbot.ini")
        calls = []
        cf = manager["Cloudflare"]("test_token_not_for_logs")

        def run(args, *rest, **kwargs):
            calls.append(args)
            self.assertNotIn(cf.token, " ".join(args))
            if "--dns-cloudflare" in args:
                self.assertEqual(
                    path.read_text().strip(), "dns_cloudflare_api_token = " + cf.token
                )
                if os.name == "posix":
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)

        request.__globals__.update(DNS_CREDENTIALS=path, run=run)
        data = dict(acme="http-01", domain="test.example.org", email="me@example.org")
        request(data, None)
        self.assertIn("--webroot", calls[0])
        self.assertFalse(path.exists())
        data["acme"] = "dns-01"
        request(data, cf)
        self.assertIn("--dns-cloudflare-credentials", calls[1])
        self.assertNotIn("--webroot", calls[1])

        def fail(*args, **kwargs):
            raise manager["Failure"]("denied")

        request.__globals__["run"] = fail
        with self.assertRaises(manager["Failure"]):
            request(data, manager["Cloudflare"]("a_new_invalid_token"))
        self.assertIn(cf.token, path.read_text())
        s = dict(self.settings, site=True, email=data["email"], acme="dns-01")
        with self.assertRaises(self.worker["Stop"]):
            self.worker["validate"](dict(settings=s, domain=data["domain"]))

    def test_limited_diagnostics(self):
        classify = runpy.run_path(str(HERE / "manager.py"))["cert_error"]
        self.assertEqual(classify("Timeout during connect", "http-01"), "http_timeout")
        self.assertEqual(classify("Incorrect TXT record", "dns-01"), "dns_challenge")
        self.assertEqual(
            classify("Cloudflare API invalid token", "dns-01"), "cf_plugin"
        )
        self.assertEqual(classify("rateLimited", "dns-01"), "acme_limit")
        Path("site.steps").write_text("error=not-a-code\nerror=cf_access\n")
        self.assertEqual(self.worker["site_progress"](), "cf_access")
        self.assertNotIn("not-a-code", Path("report").read_text())

    def test_retry_and_file_ownership(self):
        verify = self.worker["verify_retry"]
        files = verify.__globals__
        for name in ("NODE", "CONFIG", "CLI", "VHOST", "SITE", "CERTS", "BACKUPS"):
            files[name] = Path.cwd().resolve() / name
        job = "ae74b2c5-1234-4321-8777-1bc462acbb05"
        plan = {"retry_of": job, "domain": "test.example.org"}
        with self.assertRaises(self.worker["Stop"]):
            verify(plan)
        Path("failed-site").write_text(job)
        backup = files["BACKUPS"] / ("remnanode-" + job)
        backup.mkdir(parents=True)
        (backup / "sysctl.json").write_text("{}")
        files["NODE"].mkdir()
        files["CONFIG"].mkdir()
        files["CLI"].write_text("manager")
        env = files["NODE"] / ".env"
        env.write_text("test data")
        (files["NODE"] / "docker-compose.yml").write_text(files["COMPOSE"])
        Path("failed-state").write_text(
            json.dumps({"id": job, "hash": files["fingerprint"]()})
        )
        verify(plan)
        with self.assertRaises(self.worker["Stop"]):
            verify(dict(plan, retry_of="a" * 36))
        env.write_text("changed")
        with self.assertRaisesRegex(self.worker["Stop"], "retry_conflict"):
            verify(plan)
        self.assertEqual(env.read_text(), "changed")

    def test_ufw_empty_jumps_only(self):
        check = self.worker["check_input_hooks"]
        chain = dict(
            family="ip", table="filter", hook="input", name="INPUT", policy="accept"
        )
        rule = dict(
            table="filter",
            chain="INPUT",
            expr=[{"counter": {}}, {"jump": {"target": "ufw-after-input"}}],
        )
        rules = [{"chain": chain}, {"rule": rule}]
        check({"nftables": rules})
        for extra in (
            {"chain": dict(chain, name="foreign")},
            {"rule": dict(rule, chain="ufw-after-input", expr=[{"drop": None}])},
            {"rule": dict(rule, expr=[{"drop": None}])},
        ):
            with self.assertRaisesRegex(self.worker["Stop"], "firewall"):
                check({"nftables": [*rules, extra]})

    def host_worker(self):
        worker = self.worker["emit"].__globals__
        exec((HERE / "tuning.py").read_text(), worker)
        Path("profile").write_bytes((HERE / "profile.json").read_bytes())
        return worker

    def test_host_profile_bounds(self):
        worker = self.host_worker()
        profile = json.loads(Path("profile").read_text())
        self.assertEqual(sum(map(len, profile.values())), 74)
        self.assertTrue(profile.keys() <= set(worker["MANIFEST"]["host_groups"]))
        limit = worker["conntrack_limit"]
        self.assertEqual(
            [limit(n) for n in (256, 1024, 16384)], [65536, 131072, 1048576]
        )
        self.assertEqual(worker["reserved_ports"]("22,80-82,81"), {22, 80, 81, 82})
        opts = dict(groups=["ufw"], tcp=[443], udp=[], ipv6="keep", ipv6_ports=True)
        worker["validate_host"](opts)
        for change in (
            dict(groups=["shell"]),
            dict(groups=["ufw", "ufw"]),
            dict(ipv6="disable"),
            dict(groups=["logs"]),
            dict(tcp=[True]),
            dict(tcp=[443, 443]),
            dict(udp=[65536]),
            dict(command="ignored"),
        ):
            with self.assertRaises(worker["Stop"]):
                worker["validate_host"](dict(opts, **change))

    def test_host_check_cannot_install_or_apply_changed_plan(self):
        worker = self.host_worker()
        plan = dict(
            host=dict(groups=["logs"], tcp=[], udp=[], ipv6="keep", ipv6_ports=False)
        )
        install, save = Mock(), Mock()
        preview = dict(ssh=[22], digest="initial")
        with (
            patch.dict(
                worker, install=install, save_host=save, host_plan=lambda _: preview
            ),
            patch("fcntl.flock"),
            patch.dict(worker, open=lambda *_: io.StringIO()),
        ):

            def dispatch(operation):
                request = dict(id="check", operation=operation, plan=plan)
                with patch("sys.stdin", io.StringIO(json.dumps(request))):
                    worker["main"]()

            dispatch("host_check")
            self.assertEqual(worker["status"]["stage"], "ready")
            plan["check_id"] = "check"
            preview["digest"] = "modified"
            dispatch("host_apply")
            self.assertEqual(worker["status"]["reason"], "changed")
            save.assert_not_called()
            install.assert_not_called()

    def test_interrupted_host_job_restores_previous_values(self):
        worker = self.host_worker()
        job = "a" * 36
        worker["status"]["job_id"] = job
        current = Path("config")
        current.write_text("before")
        opts = dict(groups=["buffers"])
        run = Mock()
        with patch.dict(
            worker,
            BACKUPS=Path("."),
            host_file=lambda _: current,
            run=run,
            current_value=lambda _: "100",
        ):
            worker["save_host"](
                opts, dict(files={"buffers": None}), {"buffers": {"test": "200"}}
            )
            current.write_text("after")
            with (
                patch.dict(worker, current_value=lambda _: "200"),
                patch("sys.stdin", io.StringIO()),
            ):
                worker["main"]()
        self.assertEqual(current.read_text(), "before")
        self.assertFalse(Path("host-restore").exists())
        run.assert_called_once_with("sysctl", "-q", "-w", "test=100")
        self.assertIn("rollback", worker["status"]["completed"])

    def test_api_change_preserves_secret_and_only_reloads_for_new_port(self):
        worker = self.host_worker()
        Path("state").write_text(json.dumps(dict(node_port=2222, panel_ip="192.0.2.3")))
        original = "NODE_PORT=2222\nSECRET_KEY='test-only'\n"
        Path("environment").write_text(original)
        reload_api = Mock()
        with patch.dict(
            worker,
            host_file=Path,
            run=Mock(),
            host_services=Mock(),
            reload_api=reload_api,
        ):
            worker["change_access"]({}, dict(panel="192.0.2.4", api=2222))
            reload_api.assert_not_called()
            self.assertEqual(Path("environment").read_text(), original)
            worker["change_access"]({}, dict(panel="192.0.2.4", api=3222))
            reload_api.assert_called_once_with(3222)
            self.assertEqual(
                Path("environment").read_text(), original.replace("2222", "3222")
            )
            self.assertEqual(json.loads(Path("state").read_text())["node_port"], 3222)

    def test_website_change_uses_bundled_manager_and_private_input(self):
        worker = self.host_worker()
        site = dict(
            site=True,
            domain="node.example.org",
            email="test@example.org",
            transport="tls",
            cloudflare=True,
            acme="dns-01",
        )
        command = Mock()
        secret = "sample-token"
        with patch.dict(worker, run=command), open("lock", "a") as lock:
            worker["change_website"](dict(plan=dict(website=site), token=secret), lock)
        args, kwargs = command.call_args
        self.assertEqual(
            args[:5], ("/usr/bin/python3", "-I", "manager", "selfsteal", "enable")
        )
        self.assertNotIn(secret, args)
        self.assertNotIn(secret, kwargs["env"].values())
        self.assertEqual(kwargs["data"], secret + "\n")
        self.assertIn("dns-01", args)
        self.assertNotIn("--replace-dns", args)

    def test_legacy_cleanup_matches_only_owned_table_and_units(self):
        manager = runpy.run_path(str(HERE / "manager.py"))
        remove = manager["remove_legacy_scanner_rules"]
        calls = []
        tables = [
            "table inet remnanode_blocklist_extra",
            "table ip remnanode_blocklist",
            "table inet admin",
        ]

        def fake(cmd, **kwargs):
            calls.append(cmd)
            if cmd == ["nft", "list", "tables"]:
                return 0, "\n".join(tables)
            if cmd[:2] == ["systemctl", "show"]:
                return 0, "LoadState=not-found\nActiveState=inactive"
            return 0, ""

        with (
            patch.dict(
                remove.__globals__,
                run=fake,
                LEGACY_FILES=(),
                LEGACY_CACHE=Path("cache"),
            ),
            patch("shutil.which", return_value="available"),
        ):
            self.assertFalse(remove())
            tables.append("table inet remnanode_blocklist")
            self.assertTrue(remove())
        self.assertEqual(
            [cmd for cmd in calls if cmd[0] == "nft" and cmd[1] != "list"],
            [["nft", "delete", "table", "inet", "remnanode_blocklist"]],
        )
        self.assertTrue(all(cmd[0] == "nft" or cmd[1] == "show" for cmd in calls))

    def test_legacy_check_is_read_only_and_rejects_changed_table(self):
        worker = self.host_worker()
        exec((HERE / "blocklist.py").read_text(), worker)
        manager = dict(
            LEGACY_FILES=(),
            LEGACY_CACHE=Path("cache"),
            legacy_inventory=lambda: (False, [], True),
        )
        cleanup = Mock()
        preview = dict(id="review", operation="host_check", plan=dict(blocklist=True))
        table = Mock(return_value="table inet remnanode_blocklist { }")
        with (
            patch.dict(
                worker,
                host_ssh=lambda: [22],
                legacy_table=table,
                apply_blocklist=cleanup,
                open=lambda *_: io.StringIO(),
            ),
            patch("fcntl.flock"),
            patch("shutil.which", return_value="available"),
            patch("runpy.run_path", return_value=manager),
        ):
            worker["tune_host"](preview)
            self.assertIn("blocklist_table", worker["status"]["completed"])
            self.assertNotIn("inet", Path("report").read_text())
            table.return_value = ""
            apply = dict(
                id="apply",
                operation="host_apply",
                plan=dict(blocklist=True, check_id="review"),
            )
            with self.assertRaisesRegex(worker["Stop"], "changed"):
                worker["tune_host"](apply)
            with self.assertRaisesRegex(worker["Stop"], "invalid"):
                worker["tune_host"](
                    dict(preview, plan=dict(blocklist=True, table="admin"))
                )
            cleanup.assert_not_called()

    def test_cleanup_timeout_restores_backup(self):
        worker = self.host_worker()
        exec((HERE / "blocklist.py").read_text(), worker)
        worker["status"]["job_id"] = "a" * 36
        timer = Path("timer")
        timer.write_text("test")
        manager = dict(
            LEGACY_FILES=(timer,),
            LEGACY_CACHE=Path("cache"),
            legacy_inventory=lambda: (False, [], False),
            remove_legacy_scanner_rules=timer.unlink,
        )
        plan = dict(
            manager=manager,
            ssh=[22],
            table="test",
            parts=["blocklist_table"],
            active=["remnanode-blocklist.timer"],
        )
        commands = Mock()
        with (
            patch.dict(
                worker,
                BACKUPS=Path("backups"),
                run=commands,
                legacy_table=Mock(side_effect=["test", ""]),
                host_ssh=lambda: [22],
                await_panel=Mock(side_effect=worker["Stop"]("timeout")),
            ),
            patch("runpy.run_path", return_value=manager),
        ):
            with self.assertRaisesRegex(worker["Stop"], "timeout"):
                worker["apply_blocklist"](plan)
            self.assertFalse(timer.exists())
            with patch("sys.stdin", io.StringIO()):
                worker["main"]()
        self.assertEqual(timer.read_text(), "test")
        self.assertIn("rollback", worker["status"]["completed"])
        self.assertFalse(Path("blocklist-restore").exists())
        commands.assert_any_call("systemctl", "start", "remnanode-blocklist.timer")
        commands.assert_any_call(
            "nft", "-f", Path("backups") / ("blocklist-" + "a" * 36) / "table.nft"
        )

    def test_progress_allowlist(self):
        Path("site.steps").write_text("dns\nsensitive line\nwebsite\n")
        self.worker["site_progress"]()
        report = json.loads(Path("report").read_text())
        self.assertEqual(report["stage"], "website")
        self.assertEqual(report["completed"], ["checking", "dns"])


if __name__ == "__main__":
    unittest.main()
