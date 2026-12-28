"""Fixed, noninteractive Remnawave installation. Only called by the signed job service."""

import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

NODE = Path("/opt/remnanode")
CONFIG = Path("/etc/remnanode")
CLI = Path("/usr/local/sbin/remnanode")
TUNING = Path("/etc/sysctl.d/99-nodemonitor-remnanode.conf")
SNAP = Path("restore")
REPORT = Path("report")
IMAGE = "remnawave/node:latest"
MANIFEST = json.loads(Path("manifest").read_text())
status = json.loads(REPORT.read_text())
start = time.monotonic()


COMPOSE = """services:
  remnanode:
    container_name: remnanode
    hostname: remnanode
    image: remnawave/node:latest
    restart: always
    network_mode: host
    env_file: [.env]
    cap_add: [NET_ADMIN]
    ulimits:
      nofile: {soft: 1048576, hard: 1048576}
      nproc: 65535
    volumes:
      - /var/log/remnanode:/var/log/remnanode
    logging:
      driver: json-file
      options: {max-size: "20m", max-file: "3"}
"""


class Stop(Exception):
    pass


def require(ok, reason="invalid"):
    if not ok:
        raise Stop(reason)


def write(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(data)
    tmp.replace(path)


def emit(stage=None, **fields):
    global start
    if stage and stage != status["stage"]:
        if stage not in ("failed", "rollback"):
            status.setdefault("completed", []).append(status["stage"])
        status["stage"] = stage
        start = time.monotonic()
    status.update(fields, elapsed=int(time.monotonic() - start))
    write(REPORT, json.dumps(status))


SITE_ERRORS = frozenset(
    "site_packages public_ip cf_access cf_record dns_mismatch dns_ipv6 site_files nginx http_timeout http_challenge dns_challenge cf_plugin acme_limit acme_contact certificate cert_mount renewal".split()
)


def site_progress():
    path = Path("site.steps")
    if path.exists():
        for step in path.read_text().splitlines():
            if step.startswith("error=") and step[6:] in SITE_ERRORS:
                return step[6:]
            if (
                step in ("dns", "website", "certificate", "linking")
                and step not in status.get("completed", [])
                and step != status["stage"]
            ):
                emit(step)


def run(*cmd, timeout=60, data=None, env=None, capture=False, pass_fds=()):
    # No subprocess output or free-form strings enter reports or journald.
    with subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE if data else subprocess.DEVNULL,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
        pass_fds=pass_fds,
        # Nginx needs traversal/read access for ACME and static site files.
        # The CLI explicitly protects its config, tokens and backups.
        umask=0o022 if env or cmd[0] == "apt-get" else 0o077,
        text=True,
    ) as p:
        end = time.monotonic() + timeout
        while True:
            try:
                out, _ = p.communicate(data, timeout=1)
                break
            except subprocess.TimeoutExpired:
                data = None
                if time.monotonic() >= end:
                    p.kill()
                    raise Stop("timeout")
                if env:
                    site_progress()
                emit()
        reason = site_progress() if env else None
        require(p.returncode == 0, (reason or "site") if env else status["stage"])
        return out or ""


def read(*cmd):
    return run(*cmd, capture=True).strip()


def ports(values):
    require(type(values) is list and len(values) <= MANIFEST["max_ports"])
    require(all(type(p) is int and 1 <= p <= 65535 for p in values))
    require(len(set(values)) == len(values))
    return set(values)


def validate(plan):
    s = plan["settings"]
    require(s.keys() == MANIFEST["defaults"].keys())
    require(all(type(s[k]) == type(v) for k, v in MANIFEST["defaults"].items()))
    ip = ipaddress.IPv4Address(s["panel_ip"])
    require(
        not (ip.is_loopback or ip.is_multicast or ip.is_reserved or int(ip) < 2**24)
    )
    require(s["transport"] in MANIFEST["transport_ports"])
    require(s["acme"] in MANIFEST["acme"])
    require(s["acme"] != "dns-01" or s["cloudflare"])
    require(s["site"] or s["acme"] == "auto")
    tcp = ports(s["tcp"])
    udp = ports(s["udp"])
    require(tcp and s["api_port"] not in tcp)
    tcp |= ports([s["api_port"]])
    if s["http"]:
        require(80 not in tcp)
        tcp.add(80)
    if s["site"]:
        local = MANIFEST["transport_ports"][s["transport"]]
        require(s["http"] and 443 in s["tcp"] and local not in tcp)
        require(
            re.fullmatch(
                r"[a-zA-Z0-9._+%-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}", s["email"]
            )
        )
        require(
            len(plan["domain"]) <= 253
            and re.fullmatch(
                r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
                plan["domain"],
            )
        )
        tcp.add(local)
    else:
        require(not plan["domain"] and not s["cloudflare"])
    return tcp, udp


SITE = Path("/var/www/remnanode")
VHOST = Path("/etc/nginx/conf.d/remnanode-site.conf")
CERTS = Path("/etc/rw-core/certs")
BACKUPS = Path("/opt/nodemonitor/backups")
LEGACY_MANAGER = "94c4ee36d6475629f5d62172627338a0f23f2fc59a4a906a807cb7665bca1481"


def fingerprint():
    digest = hashlib.sha256()
    for path in (
        CLI,
        NODE / "docker-compose.yml",
        NODE / ".env",
        CONFIG / "config.json",
        CONFIG / "dns-cloudflare.ini",
        CONFIG / "loaded-certificate.sha256",
        VHOST,
        SITE / "current",
        CERTS / "fullchain.pem",
        CERTS / "privkey.pem",
    ):
        digest.update(str(path).encode() + b"\0")
        if path.is_symlink():
            require(path.parent in (SITE, CERTS), "retry_conflict")
            digest.update(os.readlink(path).encode())
        elif path.exists():
            require(
                path.is_file() and path.stat().st_size <= 1024 * 1024, "retry_conflict"
            )
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def verify_retry(plan):
    previous = plan["retry_of"]
    reason = "retry_conflict"
    require(re.fullmatch(r"[a-f0-9-]{36}", previous), reason)
    require(
        Path("failed-site").is_file() and Path("failed-site").read_text() == previous,
        reason,
    )
    require((BACKUPS / ("remnanode-" + previous) / "sysctl.json").is_file(), reason)
    for path in (NODE, CONFIG, SITE, CERTS, VHOST, CLI):
        require(not path.is_symlink() and path.resolve() == path, reason)
    require(NODE.is_dir() and CONFIG.is_dir() and CLI.is_file(), reason)
    require({p.name for p in NODE.iterdir()} == {".env", "docker-compose.yml"}, reason)
    require(
        {p.name for p in CONFIG.iterdir()}
        <= {"config.json", "dns-cloudflare.ini", "loaded-certificate.sha256"},
        reason,
    )
    if SITE.exists():
        require(
            all(
                p.name == "current"
                or re.fullmatch(r"release-\d{8}-\d{6}-\d{6}", p.name)
                for p in SITE.iterdir()
            ),
            reason,
        )
    if CERTS.exists():
        require(
            all(p.name in ("privkey.pem", "fullchain.pem") for p in CERTS.iterdir()),
            reason,
        )
    current = fingerprint()
    marker = Path("failed-state")
    if marker.is_file():
        saved = json.loads(marker.read_text())
        require(saved["id"] == previous and saved["hash"] == current, reason)
        if VHOST.exists():
            require(plan["domain"] == saved["domain"], reason)
    else:
        # Legacy 0.5.x left an unchanged compose template after a failed HTTP challenge.
        require(hashlib.sha256(CLI.read_bytes()).hexdigest() == LEGACY_MANAGER, reason)
        require(not VHOST.exists() and not os.path.lexists(SITE / "current"), reason)
        require(not CERTS.exists() or not any(CERTS.iterdir()), reason)
        require((NODE / "docker-compose.yml").read_text() == COMPOSE, reason)
        require({p.name for p in CONFIG.iterdir()} == {"config.json"}, reason)
        require(
            json.loads((CONFIG / "config.json").read_text()).get("mode") == "plain",
            reason,
        )
        require(
            re.fullmatch(
                r"NODE_PORT=\d+\nSECRET_KEY='[A-Za-z0-9_+/=.\-]{8,13000}'\n",
                (NODE / ".env").read_text(),
            ),
            reason,
        )


def empty_input(command):
    # ufw disable leaves jumps to empty chains on Debian and Ubuntu.
    prefix = "ufw6" if command == "ip6tables" else "ufw"
    rules = read(command, "-S").splitlines()
    require("-P INPUT ACCEPT" in rules, "firewall")
    for line in rules:
        if line.startswith("-A INPUT "):
            require(
                re.fullmatch(r"-A INPUT -j " + prefix + r"-[a-z-]+-input", line),
                "firewall",
            )
            target = line.split()[-1]
            require(
                not any(row.startswith("-A " + target + " ") for row in rules),
                "firewall",
            )


def check_input_hooks(document):
    for entry in document["nftables"]:
        chain = entry.get("chain", {})
        if chain.get("hook") == "input":
            require(
                chain.get("family") in ("ip", "ip6")
                and chain.get("table") == "filter"
                and chain.get("name") == "INPUT"
                and chain.get("policy") == "accept",
                "firewall",
            )
        rule = entry.get("rule", {})
        if rule.get("table") == "filter" and rule.get("chain") == "INPUT":
            actions = [item for item in rule["expr"] if "counter" not in item]
            require(
                len(actions) == 1
                and re.fullmatch(
                    r"ufw6?-[a-z-]+-input", actions[0].get("jump", {}).get("target", "")
                ),
                "firewall",
            )
        if rule.get("table") == "filter" and re.fullmatch(
            r"ufw6?-[a-z-]+-input", rule.get("chain", "")
        ):
            raise Stop("firewall")


def inspect(plan):
    tcp, udp = validate(plan)
    require(
        any(
            "ID=" + v in Path("/etc/os-release").read_text().splitlines()
            for v in MANIFEST["os"]
        ),
        "unsupported",
    )
    require(
        all(
            shutil.which(x)
            for x in (
                "ss",
                "sshd",
                "docker",
                "apt-get",
                "systemctl",
                "iptables",
                "ip6tables",
            )
        ),
        "unsupported",
    )
    run("docker", "compose", "version")
    require(shutil.disk_usage("/").free > 900 * 1024**2, "storage")
    require(not SNAP.exists(), "rollback_failed")
    retry = bool(plan.get("retry_of"))
    require(not os.path.lexists(TUNING), "installed")
    if retry:
        verify_retry(plan)
    else:
        require(not any(os.path.lexists(p) for p in (NODE, CONFIG, CLI)), "installed")
    if plan["settings"]["site"] and not retry:
        require(
            not any(
                os.path.lexists(p)
                for p in (
                    "/var/www/remnanode",
                    "/etc/nginx/conf.d/remnanode-site.conf",
                    "/etc/rw-core/certs",
                )
            ),
            "installed",
        )
    containers = read("docker", "ps", "-a", "--format", "{{.Names}}").splitlines()
    require("remnanode" not in containers, "retry_busy" if retry else "installed")
    busy = any(c != "nodemonitor-node-agent-1" for c in containers)
    ssh = set()
    for line in read("ss", "-Hlntup").splitlines():
        proto, _, _, _, addr, *meta = line.split()
        host, port = addr.rsplit(":", 1)
        port = int(port)
        if (
            retry
            and plan["settings"]["site"]
            and proto == "tcp"
            and port in (80, MANIFEST["transport_ports"][plan["settings"]["transport"]])
            and '"nginx"' in line
            and (port == 80 or VHOST.exists())
        ):
            continue
        require(port not in (tcp if proto == "tcp" else udp), "occupied")
        if proto == "tcp" and '"sshd"' in line:
            ssh.add(port)
        elif not (
            host.startswith(("127.", "[::1]"))
            or '"systemd-resolve"' in line
            or port == 68
            and '"systemd-network"' in line
        ):
            busy = True
    configured = set(map(int, re.findall(r"^port (\d+)$", read("sshd", "-T"), re.M)))
    require(ssh and len(ssh) <= 16 and configured.issubset(ssh), "ssh")
    ufw = bool(shutil.which("ufw"))
    active = ufw and read("ufw", "status").startswith("Status: active")
    if not active:
        if ufw:
            require(
                "ufw " not in read("ufw", "show", "added").split("\n", 1)[-1],
                "firewall",
            )
        for cmd in ("iptables", "ip6tables"):
            empty_input(cmd)
        if shutil.which("nft"):
            check_input_hooks(json.loads(read("nft", "-j", "list", "ruleset")))
        require(not busy, "firewall")
    if ufw:
        require(
            "IPV6=yes" in Path("/etc/default/ufw").read_text().splitlines(), "firewall"
        )
    mode = "preserve" if active else "strict"
    # Never broaden an existing SSH allow list or change global settings on a shared server.
    if active:
        require(
            "Default: deny (incoming)" in read("ufw", "status", "verbose"), "firewall"
        )
        require(not plan["settings"]["restrict_userns"], "firewall")
    return dict(ssh_ports=sorted(ssh), firewall=mode)


def snapshot(job, settings):
    directory = BACKUPS / ("remnanode-" + job)
    directory.mkdir(mode=0o700)
    shutil.copytree("/etc/ufw", directory / "ufw", symlinks=True)
    shutil.copy2("/etc/default/ufw", directory / "defaults")
    changes = {}
    if settings["restrict_userns"]:
        changes["user.max_user_namespaces"] = "0"
    if settings["ipv6"]:
        for scope in ("all", "default"):
            changes["net.ipv6.conf." + scope + ".disable_ipv6"] = "0"
    old = {key: read("sysctl", "-n", key) for key in changes}
    write(directory / "sysctl.json", json.dumps(old))
    write(SNAP, json.dumps({"directory": str(directory), "mode": status["firewall"]}))
    if changes:
        write(TUNING, "".join(k + "=" + v + "\n" for k, v in changes.items()))
        run("sysctl", "-p", TUNING)


def restore():
    if not SNAP.exists():
        return
    info = json.loads(SNAP.read_text())
    directory = Path(info["directory"])
    if info["mode"] == "strict":
        run("ufw", "--force", "disable")
    shutil.copytree(directory / "ufw", "/etc/ufw", dirs_exist_ok=True, symlinks=True)
    shutil.copy2(directory / "defaults", "/etc/default/ufw")
    if info["mode"] == "preserve":
        run("ufw", "reload")
    for k, v in json.loads((directory / "sysctl.json").read_text()).items():
        run("sysctl", "-w", k + "=" + v)
    TUNING.unlink(missing_ok=True)
    SNAP.unlink()


def configure_firewall(s):
    strict = status["firewall"] == "strict"
    if strict:
        run("ufw", "default", "deny", "incoming")
        for port in status["ssh_ports"]:
            run("ufw", "allow", str(port) + "/tcp")
    for proto in ("tcp", "udp"):
        public = s[proto] + ([80] if proto == "tcp" and s["http"] else [])
        for port in public:
            run(
                "ufw",
                "allow",
                "proto",
                proto,
                "from",
                "any" if s["ipv6"] else "0.0.0.0/0",
                "to",
                "any",
                "port",
                str(port),
            )
    api = str(s["api_port"])
    run("ufw", "insert", "1", "deny", api + "/tcp")
    run(
        "ufw",
        "insert",
        "1",
        "allow",
        "proto",
        "tcp",
        "from",
        s["panel_ip"],
        "to",
        "any",
        "port",
        api,
    )
    if strict:
        run("ufw", "--force", "enable")
    rules = read("ufw", "status")
    require(
        rules.startswith("Status: active")
        and re.search(
            r"^" + api + r"/tcp\s+ALLOW\s+" + re.escape(s["panel_ip"]) + r"\s*$",
            rules,
            re.M,
        ),
        "firewall",
    )
    # Reject an existing broader rule ahead of the scoped API allow/deny pair.
    listed = rules.splitlines()[4:]
    require(
        len(listed) >= 2
        and listed[0].startswith(api + "/tcp ")
        and "ALLOW" in listed[0]
        and listed[1].startswith(api + "/tcp ")
        and "DENY" in listed[1],
        "firewall",
    )
    await_panel()


def await_panel():
    # Start waiting only once rules are actually live.
    emit("firewall")
    for _ in range(45):
        if Path("ack").exists() and Path("ack").read_text() == status["job_id"]:
            return
        time.sleep(1)
        emit()
    raise Stop("timeout")


def configure(s, secret, retry=False):
    if retry:
        directory = Path(json.loads(SNAP.read_text())["directory"]) / "previous"
        directory.mkdir(mode=0o700)
        for path in (NODE, CONFIG):
            shutil.copytree(
                path,
                directory / path.parent.name,
                symlinks=True,
                ignore=shutil.ignore_patterns("dns-cloudflare.ini"),
            )
        shutil.copy2(CLI, directory / "manager")
        emit(site_started=True)
    else:
        NODE.mkdir()
        CONFIG.mkdir()
    Path("owned").touch()
    Path("/var/log/remnanode").mkdir(exist_ok=True)
    write(CLI, Path("manager").read_text())
    CLI.chmod(0o755)
    write(
        CONFIG / "config.json",
        json.dumps(
            dict(
                version=1,
                mode="plain",
                transport=s["transport"],
                domain="",
                email=s["email"],
                panel_ip=s["panel_ip"],
                node_port=s["api_port"],
                local_port=MANIFEST["transport_ports"][s["transport"]],
                ipv6=s["ipv6"],
                udp=bool(s["udp"]),
                repo="https://github.com/bypara/sleepy-cat.git",
                site_ref="HEAD",
                site_subdir=".",
                cloudflare=False,
            )
        ),
    )
    write(
        NODE / ".env",
        "NODE_PORT=" + str(s["api_port"]) + "\nSECRET_KEY='" + secret + "'\n",
    )
    write(
        NODE / "docker-compose.yml",
        COMPOSE,
    )


def install(job):
    plan = job["plan"]
    s = plan["settings"]
    actual = inspect(plan)
    emit(**actual)
    if job["operation"] == "check":
        emit("ready")
        return
    require(all(plan[k] == v for k, v in actual.items()), "changed")
    require(re.fullmatch(r"[A-Za-z0-9_+/=.\-]{8,13000}", job["secret"]))
    if s["cloudflare"]:
        require(re.fullmatch(r"[a-zA-Z0-9._-]{10,512}", job["token"]))
    emit("dependencies")
    if (
        not shutil.which("ufw")
        or not Path("/usr/lib/python3/dist-packages/yaml").exists()
        or s["site"]
    ):
        run("apt-get", "update", "-qq", timeout=300)
        run(
            "apt-get",
            "install",
            "-y",
            "--no-install-recommends",
            *MANIFEST["dependencies"],
            timeout=600,
        )
    emit("download")
    run("docker", "pull", IMAGE, timeout=900)
    require(inspect(plan) == actual, "changed")
    emit("backup")
    snapshot(job["id"], s)
    emit("configuration")
    configure_firewall(s)
    if plan.get("retry_of"):
        verify_retry(plan)
    configure(s, job["secret"], bool(plan.get("retry_of")))
    if s["site"]:
        Path("site.steps").unlink(missing_ok=True)
        emit("site", site_started=True)
        args = [
            CLI,
            "selfsteal",
            "enable",
            "--acme",
            s["acme"],
            "--domain",
            plan["domain"],
            "--email",
            s["email"],
            "--transport",
            s["transport"],
        ]
        if s["cloudflare"]:
            args.append("--cloudflare")
        run(
            *args,
            timeout=1100,
            data=job["token"] + "\n",
            env=dict(os.environ, NM_TOKEN_STDIN="1"),
        )
    emit("starting")
    run(
        "docker",
        "compose",
        "-f",
        NODE / "docker-compose.yml",
        "up",
        "-d",
        "--pull",
        "never",
        timeout=120,
    )
    emit("verifying")
    for _ in range(45):
        if read("docker", "inspect", "-f", "{{.State.Running}}", "remnanode") == "true":
            try:
                with socket.create_connection(("127.0.0.1", s["api_port"]), timeout=1):
                    break
            except OSError:
                pass
        time.sleep(1)
        emit()
    else:
        raise Stop("verifying")
    Path("owned").unlink()
    Path("failed-state").unlink(missing_ok=True)
    Path("failed-site").unlink(missing_ok=True)
    SNAP.unlink()
    emit("succeeded")


def main():
    job = sys.stdin.read()
    try:
        if Path("blocklist-restore").exists():
            return recover_blocklist()
        if Path("host-restore").exists():
            return recover_host()
        require(job, "interrupted")
        request = json.loads(job)
        if request["operation"] in ("host_check", "host_apply"):
            return tune_host(request)
        install(request)
    except Exception as error:
        reason = str(error) if isinstance(error, Stop) else status["stage"]
        if Path("blocklist-restore").exists():
            return recover_blocklist(reason)
        if Path("host-restore").exists():
            return recover_host(reason)
        if SNAP.exists() and json.loads(SNAP.read_text())["directory"].endswith(
            "-" + status["job_id"]
        ):
            emit("rollback")
            try:
                if Path("owned").exists() and (NODE / "docker-compose.yml").is_file():
                    run("docker", "compose", "-f", NODE / "docker-compose.yml", "down")
                if Path("owned").exists() and not status.get("site_started"):
                    for path in (
                        NODE / ".env",
                        NODE / "docker-compose.yml",
                        CONFIG / "config.json",
                        CLI,
                    ):
                        path.unlink(missing_ok=True)
                    for path in (NODE, CONFIG):
                        if path.is_dir():
                            path.rmdir()
            except Exception:
                reason = "rollback_failed"
            Path("owned").unlink(missing_ok=True)
            try:
                restore()
                status.setdefault("completed", []).append("rollback")
                if status.get("site_started") and job:
                    write(
                        Path("failed-state"),
                        json.dumps(
                            dict(
                                id=status["job_id"],
                                hash=fingerprint(),
                                domain=json.loads(job)["plan"]["domain"],
                            )
                        ),
                    )
            except Exception:
                reason = "rollback_failed"
        emit("failed", reason=reason)


if __name__ == "__main__":
    main()
