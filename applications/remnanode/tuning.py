"""Host-only operations. Embedded together with install.py in the signed Helper."""

import fcntl
import tempfile

HOST_FILES = {
    "modules": "/etc/modules-load.d/nodemonitor-remnanode.conf",
    "hash": "/etc/modprobe.d/nodemonitor-remnanode.conf",
    "docker": "/etc/docker/daemon.json",
    "logs": "/etc/logrotate.d/remnanode",
    "state": "/etc/remnanode/config.json",
    "environment": "/opt/remnanode/.env",
}
HASH_PATH = "/sys/module/nf_conntrack/parameters/hashsize"
LOG_CONFIG = """/var/log/remnanode/*.log {
    size 50M
    rotate 5
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
}
"""
DAEMON = {
    "log-driver": "json-file",
    "log-opts": {"max-size": "20m", "max-file": "3"},
    "live-restore": True,
}


def host_file(name):
    if name in HOST_FILES:
        return Path(HOST_FILES[name])
    require(name in MANIFEST["host_groups"] + ["ipv6"])
    return Path("/etc/sysctl.d/99-zz-nodemonitor-" + name + ".conf")


def replace_file(path, data, mode=0o644):
    path.parent.mkdir(exist_ok=True, mode=0o755)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            tmp.chmod(mode)
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)


def validate_host(opts):
    require(set(opts) == {"groups", "ipv6", "ipv6_ports", "tcp", "udp"})
    groups = opts["groups"]
    require(type(groups) is list and all(g in MANIFEST["host_groups"] for g in groups))
    require(len(groups) == len(set(groups)) and opts["ipv6"] in MANIFEST["host_ipv6"])
    require(groups or opts["ipv6"] != "keep")
    require(type(opts["ipv6_ports"]) is bool)
    if opts["ipv6_ports"]:
        require("ufw" in groups and opts["ipv6"] != "disable")
    ports(opts["tcp"])
    ports(opts["udp"])


def host_ssh():
    listening = {
        int(line.split()[3].rsplit(":", 1)[1])
        for line in read("ss", "-Hlntp").splitlines()
        if '"sshd"' in line
    }
    configured = set(map(int, re.findall(r"^port (\d+)$", read("sshd", "-T"), re.M)))
    require(configured and configured <= listening and len(listening) <= 16, "ssh")
    return sorted(listening)


def node_running():
    require(
        (NODE / "docker-compose.yml").is_file() and (NODE / ".env").is_file(),
        "missing_profile",
    )
    require(
        read("docker", "inspect", "-f", "{{.State.Running}}", "remnanode") == "true",
        "missing_profile",
    )


def conntrack_limit(mem_mb):
    return min(1048576, max(65536, mem_mb * 128))


def current_value(key):
    path = Path("/proc/sys") / key.replace(".", "/")
    return " ".join(path.read_text().split()) if path.is_file() else None


def host_plan(opts):
    validate_host(opts)
    require(not SNAP.exists() and not Path("host-restore").exists(), "busy")
    node_running()
    ssh = host_ssh()
    groups = opts["groups"]
    match = re.search(
        r"""^NODE_PORT=(['"]?)(\d+)\1[ \t]*$""", (NODE / ".env").read_text(), re.M
    )
    require(match and 1 <= int(match[2]) <= 65535, "missing_profile")
    api = int(match[2])
    require(
        api not in ssh and not set(opts["tcp"]).intersection(ssh + [api]), "occupied"
    )
    if opts["ipv6"] == "disable":
        require(
            not read("ip", "-6", "addr", "show", "scope", "global")
            and not read("ip", "-6", "route", "show", "default")
            and not read("ss", "-H6nt", "state", "established"),
            "ipv6",
        )
    panel = ""
    if "ufw" in groups:
        require(
            shutil.which("ufw")
            and "Default: deny (incoming)" in read("ufw", "status", "verbose")
            and "IPV6=yes" in Path("/etc/default/ufw").read_text().splitlines(),
            "firewall",
        )
        state = json.loads((CONFIG / "config.json").read_text())
        address = ipaddress.IPv4Address(state.get("panel_ip"))
        require(
            not (
                address.is_loopback
                or address.is_multicast
                or address.is_reserved
                or int(address) < 2**24
            )
            and state.get("node_port") == api,
            "missing_profile",
        )
        panel = str(address)
        # Never publish a different application's occupied ports.
        for line in read("ss", "-Hlntup").splitlines():
            proto, _, _, _, addr, *_ = line.split()
            port = int(addr.rsplit(":", 1)[1])
            if port in opts.get(proto, []):
                require(
                    '"xray"' in line
                    or (proto == "tcp" and port == 80 and '"nginx"' in line),
                    "occupied",
                )
    if "apparmor" in groups:
        require(
            current_value("kernel.apparmor_restrict_unprivileged_userns") is not None,
            "unsupported",
        )
    if "logs" in groups:
        require(
            Path("/var/log/remnanode").is_dir()
            and not Path("/var/log/remnanode").is_symlink(),
            "conflict",
        )
    if "clock" in groups:
        require(
            read("timedatectl", "show", "-p", "CanNTP", "--value") == "yes", "clock"
        )
    names = set(groups) - {"ufw", "clock"}
    if "transport" in groups or "conntrack" in groups:
        names.add("modules")
    if "conntrack" in groups:
        names.add("hash")
    if opts["ipv6"] != "keep":
        names.add("ipv6")
    files = {}
    for name in sorted(names):
        path = host_file(name)
        require(
            not path.is_symlink() and (not path.exists() or path.is_file()), "conflict"
        )
        if path.exists():
            require(path.stat().st_size < 1048576, "conflict")
            files[name] = hashlib.sha256(path.read_bytes()).hexdigest()
        else:
            files[name] = None
    if "ufw" in groups:
        files["rules"] = hashlib.sha256(
            read("ufw", "status", "numbered").encode()
        ).hexdigest()
    proof = json.dumps([opts, ssh, api, panel, files, fingerprint()], sort_keys=True)
    return dict(
        ssh=ssh,
        api=api,
        panel=panel,
        files=files,
        digest=hashlib.sha256(proof.encode()).hexdigest(),
    )


def try_module(name):
    return (
        subprocess.run(
            ["modprobe", name],
            timeout=10,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode
        == 0
    )


def host_values(opts, plan):
    profiles = json.loads(Path("profile").read_text())
    groups = opts["groups"]
    modules = []
    dynamic = {}
    if "transport" in groups:
        for name in ("tcp_bbr", "sch_fq"):
            if try_module(name):
                modules.append(name)
        available = current_value("net.ipv4.tcp_available_congestion_control").split()
        dynamic["$CONGESTION_CONTROL"] = "bbr" if "bbr" in available else "cubic"
        dynamic["$QUEUE_DISCIPLINE"] = "fq" if "sch_fq" in modules else "fq_codel"
        reserved = current_value("net.ipv4.ip_local_reserved_ports")
        extra = sorted(set(plan["ssh"] + [plan["api"]] + opts["tcp"] + opts["udp"]))
        keep = set(filter(None, reserved.split(",")))
        dynamic["$RESERVED_PORTS"] = ",".join(sorted(keep.union(map(str, extra))))
    if "conntrack" in groups:
        if try_module("nf_conntrack"):
            modules.append("nf_conntrack")
        mem = int(re.search(r"MemTotal:\s+(\d+)", Path("/proc/meminfo").read_text())[1])
        limit = conntrack_limit(mem // 1024)
        require(
            int(current_value("net.netfilter.nf_conntrack_count")) < limit, "tuning"
        )
        dynamic["$CONNTRACK_MAX"] = str(limit)
    profiles["apparmor"] = {"kernel.apparmor_restrict_unprivileged_userns": "1"}
    selected = list(groups)
    if opts["ipv6"] != "keep":
        selected.append("ipv6")
        profiles["ipv6"] = {
            "net.ipv6.conf." + k + ".disable_ipv6": "1"
            if opts["ipv6"] == "disable"
            else "0"
            for k in ("all", "default", "lo")
        }
    values = {}
    for group in selected:
        if group not in profiles:
            continue
        values[group] = {}
        for key, raw in profiles[group].items():
            if current_value(key) is None:
                continue
            value = dynamic.get(raw, raw)
            require(not value.startswith("$"), "invalid")
            values[group][key] = value
        require(values[group], "unsupported")
    return values, modules


def save_host(opts, plan, values):
    directory = BACKUPS / ("host-" + status["job_id"])
    directory.mkdir(parents=True, mode=0o700)
    groups = opts["groups"]
    record = dict(files={}, sysctl={}, groups=groups)
    for name in plan["files"]:
        if name == "rules":
            shutil.copytree("/etc/ufw", directory / "ufw", symlinks=True)
            continue
        path = host_file(name)
        if name == "docker" and path.exists():
            continue
        if path.exists():
            shutil.copy2(path, directory / name)
        record["files"][name] = path.exists()
    for changes in values.values():
        for key in changes:
            record["sysctl"][key] = current_value(key)
    if "ipv6" in values:
        for path in Path("/proc/sys/net/ipv6/conf").glob("*/disable_ipv6"):
            record.setdefault("interfaces", {})[path.parent.name] = (
                path.read_text().strip()
            )
    if "conntrack" in groups and Path(HASH_PATH).exists():
        record["hash"] = Path(HASH_PATH).read_text().strip()
    if "clock" in groups:
        record["ntp"] = read("timedatectl", "show", "-p", "NTP", "--value")
    if "docker" in groups:
        record["enabled"] = Path(
            "/etc/systemd/system/multi-user.target.wants/docker.service"
        ).exists()
    write(directory / "before.json", json.dumps(record))
    write(directory / "profile.json", json.dumps(values))
    write(Path("host-restore"), status["job_id"])
    return directory


def recover_host(reason="interrupted"):
    emit("rollback")
    marker = Path("host-restore")
    failed = []

    def attempt(fn, *args):
        try:
            fn(*args)
        except Exception:
            failed.append(True)

    try:
        job = marker.read_text()
        require(re.fullmatch(r"[a-f0-9-]{36}", job))
        directory = BACKUPS / ("host-" + job)
        record = json.loads((directory / "before.json").read_text())
        if "ufw" in record["groups"]:
            try:
                shutil.copytree(
                    directory / "ufw", "/etc/ufw", dirs_exist_ok=True, symlinks=True
                )
                run("ufw", "reload")
            except Exception:
                failed.append(True)
        for name, existed in record["files"].items():
            path = host_file(name)
            if existed:
                attempt(shutil.copy2, directory / name, path)
            else:
                attempt(path.unlink, True)
        if "environment" in record["files"]:
            attempt(
                reload_api, json.loads((directory / "state").read_text())["node_port"]
            )
        for k, v in record["sysctl"].items():
            if current_value(k) != v:
                attempt(run, "sysctl", "-q", "-w", k + "=" + v)
        for interface, value in record.get("interfaces", {}).items():
            path = Path("/proc/sys/net/ipv6/conf") / interface / "disable_ipv6"
            if path.exists() and path.read_text().strip() != value:
                attempt(path.write_text, value)
        if "hash" in record and Path(HASH_PATH).read_text().strip() != record["hash"]:
            attempt(Path(HASH_PATH).write_text, record["hash"])
        if "ntp" in record:
            attempt(run, "timedatectl", "set-ntp", record["ntp"])
        if "enabled" in record:
            if not record["enabled"]:
                attempt(run, "systemctl", "disable", "docker.service")
            if "docker" in record["files"]:
                attempt(run, "systemctl", "reload", "docker.service")
        if not failed:
            marker.unlink()
            status.setdefault("completed", []).append("rollback")
    except Exception:
        failed.append(True)
    emit("failed", reason="rollback_failed" if failed else reason)


def reserved_ports(value):
    numbers = set()
    for spec in filter(None, value.split(",")):
        first, _, last = spec.partition("-")
        numbers.update(range(int(first), int(last or first) + 1))
    return numbers


def apply_kernel(values, modules):
    if modules:
        path = host_file("modules")
        previous = path.read_text().splitlines() if path.exists() else []
        replace_file(path, ("\n".join(sorted(set(previous + modules))) + "\n").encode())
    if "conntrack" in values:
        size = int(values["conntrack"]["net.netfilter.nf_conntrack_max"]) // 4
        replace_file(
            host_file("hash"), f"options nf_conntrack hashsize={size}\n".encode()
        )
        if Path(HASH_PATH).exists() and os.access(HASH_PATH, os.W_OK):
            Path(HASH_PATH).write_text(str(size))
    for group, changes in values.items():
        path = host_file(group)
        content = "".join(f"{key} = {value}\n" for key, value in changes.items())
        replace_file(path, content.encode())
        run("sysctl", "-q", "-p", path)
        for key, value in changes.items():
            actual = current_value(key)
            if key == "net.ipv4.ip_local_reserved_ports":
                require(reserved_ports(actual) == reserved_ports(value), "tuning")
            else:
                require(actual == value, "tuning")


def host_services(opts, plan):
    groups = opts["groups"]
    if "clock" in groups:
        emit("clock")
        run("timedatectl", "set-ntp", "true")
        require(read("timedatectl", "show", "-p", "NTP", "--value") == "yes", "clock")
    if "logs" in groups:
        emit("logs")
        path = host_file("logs")
        replace_file(path, LOG_CONFIG.encode())
        run("logrotate", "--debug", path)
    if "docker" in groups:
        emit("docker")
        run("systemctl", "enable", "docker.service")
        if plan["files"]["docker"] is None:
            replace_file(host_file("docker"), json.dumps(DAEMON).encode())
            run("dockerd", "--validate", "--config-file", host_file("docker"))
            run("systemctl", "reload", "docker.service")
    if "ufw" in groups:
        emit("host_rules")
        api = str(plan["api"])
        run("ufw", "insert", "1", "deny", api + "/tcp")
        run(
            "ufw",
            "insert",
            "1",
            "allow",
            "proto",
            "tcp",
            "from",
            plan["panel"],
            "to",
            "any",
            "port",
            api,
        )
        for proto in ("tcp", "udp"):
            for port in opts[proto]:
                run(
                    "ufw",
                    "allow",
                    "proto",
                    proto,
                    "from",
                    "any" if opts["ipv6_ports"] else "0.0.0.0/0",
                    "to",
                    "any",
                    "port",
                    str(port),
                )
        rules = read("ufw", "status").splitlines()[4:]
        require(
            len(rules) >= 2
            and rules[0].startswith(api + "/tcp ")
            and "ALLOW" in rules[0]
            and rules[0].split("#")[0].strip().endswith(" " + plan["panel"])
            and rules[1].startswith(api + "/tcp ")
            and "DENY" in rules[1],
            "firewall",
        )


def reload_api(port):
    run(
        "docker",
        "compose",
        "-f",
        NODE / "docker-compose.yml",
        "up",
        "-d",
        "--no-deps",
        "--pull",
        "never",
        "--no-build",
        "remnanode",
        timeout=60,
    )
    for _ in range(30):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(1)
    raise Stop("verifying")


def existing_plan(request):
    if "host" in request:
        opts = request["host"]
        return opts, host_plan(opts)
    opts = dict(groups=["ufw"], ipv6="keep", ipv6_ports=False, tcp=[], udp=[])
    plan = host_plan(opts)
    state = json.loads(host_file("state").read_text())
    require(
        state.get("version") == 1 and state.get("mode") in ("plain", "selfsteal"),
        "missing_profile",
    )
    if "access" in request:
        access = request["access"]
        address = ipaddress.IPv4Address(access["panel_ip"] or plan["panel"])
        require(
            not (
                address.is_loopback
                or address.is_multicast
                or address.is_reserved
                or int(address) < 2**24
            )
        )
        target = access["api_port"] if access["api_port"] is not None else plan["api"]
        require(type(target) is int and 1 <= target <= 65535)
        plan["files"]["state"] = True
        if target != plan["api"]:
            require(
                target >= 1024
                and target not in plan["ssh"] + [state.get("local_port")]
                and not read("ss", "-Hlnt", "sport", "=", ":" + str(target)),
                "occupied",
            )
            require(
                read(
                    "docker",
                    "compose",
                    "-f",
                    NODE / "docker-compose.yml",
                    "config",
                    "--services",
                )
                == "remnanode",
                "conflict",
            )
            image = read("docker", "inspect", "-f", "{{.Config.Image}}", "remnanode")
            require(
                image == IMAGE
                and read("docker", "image", "inspect", "-f", "{{.Id}}", IMAGE)
                == read("docker", "inspect", "-f", "{{.Image}}", "remnanode"),
                "conflict",
            )
            plan["files"]["environment"] = True
        plan["panel"], plan["api"] = str(address), target
    else:
        website = dict(request["website"])
        domain = website.pop("domain")
        require(set(website) == {"site", "email", "transport", "cloudflare", "acme"})
        settings = dict(
            MANIFEST["defaults"],
            panel_ip=plan["panel"],
            api_port=plan["api"],
            **website,
        )
        validate(dict(settings=settings, domain=domain))
        require(
            CLI.is_file() and not CLI.is_symlink() and "selfsteal" in CLI.read_text(),
            "missing_profile",
        )
        require(not VHOST.exists() or state["mode"] == "selfsteal", "conflict")
    payload = json.dumps(
        [plan["digest"], request.get("website"), request.get("access")], sort_keys=True
    )
    plan["digest"] = hashlib.sha256(payload.encode()).hexdigest()
    return opts, plan


def change_access(opts, plan):
    state_path = host_file("state")
    state = json.loads(state_path.read_text())
    old_port, old_ip = state["node_port"], state["panel_ip"]
    emit("configuration")
    if (old_port, old_ip) != (plan["api"], plan["panel"]):
        run(
            "ufw",
            "--force",
            "delete",
            "allow",
            "from",
            old_ip,
            "to",
            "any",
            "port",
            str(old_port),
            "proto",
            "tcp",
        )
    host_services(opts, plan)
    state.update(panel_ip=plan["panel"], node_port=plan["api"])
    replace_file(state_path, json.dumps(state).encode(), 0o600)
    if old_port != plan["api"]:
        env = host_file("environment")
        text, count = re.subn(
            r"^NODE_PORT=.*$",
            "NODE_PORT=" + str(plan["api"]),
            env.read_text(),
            flags=re.M,
        )
        require(count == 1, "conflict")
        replace_file(env, text.encode(), 0o600)
        emit("verifying")
        reload_api(plan["api"])


def change_website(job, lock):
    website = job["plan"]["website"]
    token = job.get("token", "")
    if website["cloudflare"]:
        require(re.fullmatch(r"[a-zA-Z0-9._-]{10,512}", token))
    args = [
        "/usr/bin/python3",
        "-I",
        "manager",
        "selfsteal",
        "enable" if website["site"] else "disable",
        "--panel-updated",
    ]
    if website["site"]:
        args += [
            "--domain",
            website["domain"],
            "--email",
            website["email"],
            "--transport",
            website["transport"],
            "--acme",
            website["acme"],
            "--cloudflare" if website["cloudflare"] else "--manual-dns",
        ]
    Path("site.steps").unlink(missing_ok=True)
    emit("site")
    run(
        *args,
        timeout=1100,
        data=token + "\n",
        env=dict(os.environ, NM_TOKEN_STDIN="1", NM_MANAGER_LOCK=str(lock.fileno())),
        pass_fds=(lock.fileno(),),
    )


def tune_host(job):
    with open("/run/remnanode-manager.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Stop("busy")
        cleanup = "blocklist" in job["plan"]
        if cleanup:
            plan = blocklist_plan(job)
        else:
            opts, plan = existing_plan(job["plan"])
        proof = Path("host-preview")
        if job["operation"] == "host_check":
            write(proof, json.dumps([job["id"], plan["digest"], time.time()]))
            if cleanup:
                status["completed"] = plan["parts"] or ["blocklist_empty"]
            emit("ready", ssh_ports=plan["ssh"], firewall="preserve")
            return
        require(proof.exists(), "changed")
        check_id, digest, checked = json.loads(proof.read_text())
        require(
            check_id == job["plan"]["check_id"]
            and digest == plan["digest"]
            and 0 <= time.time() - checked <= 600,
            "changed",
        )
        proof.unlink()
        emit("backup", ssh_ports=plan["ssh"], firewall="preserve")
        if cleanup:
            return apply_blocklist(plan)
        if "logs" in opts["groups"] and not shutil.which("logrotate"):
            run("apt-get", "update", "-qq", timeout=300)
            run(
                "apt-get",
                "install",
                "-y",
                "--no-install-recommends",
                "logrotate",
                timeout=600,
            )
            require(host_plan(opts)["digest"] == digest, "changed")
        if "website" in job["plan"]:
            await_panel()
            change_website(job, lock)
            node_running()
            emit("succeeded")
            return
        if "access" in job["plan"]:
            save_host(opts, plan, {})
            change_access(opts, plan)
        else:
            values, modules = host_values(opts, plan)
            save_host(opts, plan, values)
            emit("tuning")
            apply_kernel(values, modules)
            host_services(opts, plan)
        require(host_ssh() == plan["ssh"], "ssh")
        node_running()
        await_panel()
        Path("host-restore").unlink()
        emit("succeeded")
