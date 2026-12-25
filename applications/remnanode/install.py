"""Fixed, noninteractive Remnawave installation. Only called by the signed job service."""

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


def run(*cmd, timeout=60, data=None, env=None, capture=False):
    # No subprocess output or free-form strings enter reports or journald.
    with subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE if data else subprocess.DEVNULL,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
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
    require(
        not any(os.path.lexists(p) for p in (NODE, CONFIG, CLI, TUNING)), "installed"
    )
    if plan["settings"]["site"]:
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
    require("remnanode" not in containers, "installed")
    busy = any(c != "nodemonitor-node-agent-1" for c in containers)
    ssh = set()
    for line in read("ss", "-Hlntup").splitlines():
        proto, _, _, _, addr, *meta = line.split()
        host, port = addr.rsplit(":", 1)
        port = int(port)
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
            require(read(cmd, "-S", "INPUT") == "-P INPUT ACCEPT", "firewall")
        if shutil.which("nft"):
            require("hook input" not in read("nft", "list", "ruleset"), "firewall")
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
    directory = Path("/opt/nodemonitor/backups") / ("remnanode-" + job)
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
    # Start waiting only once rules are actually live.
    emit("firewall")
    for _ in range(45):
        if Path("ack").exists() and Path("ack").read_text() == status["job_id"]:
            return
        time.sleep(1)
        emit()
    raise Stop("timeout")


def configure(s, secret):
    NODE.mkdir()
    CONFIG.mkdir()
    Path("owned").touch()
    Path("/var/log/remnanode").mkdir(exist_ok=True)
    shutil.copyfile("manager", CLI)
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
        """services:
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
""",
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
    configure(s, job["secret"])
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
    SNAP.unlink()
    emit("succeeded")


def main():
    job = sys.stdin.read()
    try:
        require(job, "interrupted")
        install(json.loads(job))
    except Exception as error:
        reason = str(error) if isinstance(error, Stop) else status["stage"]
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
            except Exception:
                reason = "rollback_failed"
        emit("failed", reason=reason)


if __name__ == "__main__":
    main()
