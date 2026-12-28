"""Embedded Helper operation for the retired Remnanode IP list only."""

import runpy


def legacy_paths(manager):
    return (*manager["LEGACY_FILES"], manager["LEGACY_CACHE"])


def legacy_table():
    if (
        "table inet remnanode_blocklist"
        not in read("nft", "list", "tables").splitlines()
    ):
        return ""
    # Omit changing counters. Never include the contents in a report.
    table = read("nft", "-s", "list", "table", "inet", "remnanode_blocklist")
    require(table.startswith("table inet remnanode_blocklist {"), "blocklist_check")
    return table + "\n"


def blocklist_plan(job):
    expected = (
        {"blocklist"} if job["operation"] == "host_check" else {"blocklist", "check_id"}
    )
    require(set(job["plan"]) == expected and job["plan"]["blocklist"] is True)
    require(not SNAP.exists() and not Path("host-restore").exists(), "busy")
    require(shutil.which("nft") and shutil.which("systemctl"), "blocklist_check")
    ssh = host_ssh()
    manager = runpy.run_path("manager")
    try:
        _, units, _ = manager["legacy_inventory"]()
        table = legacy_table()
        active = []
        for unit in units:
            state = read("systemctl", "show", "-p", "ActiveState", "--value", unit)
            require(state in ("active", "inactive", "failed"), "busy")
            if state == "active":
                if unit.endswith(".timer"):
                    active.append(unit)
                else:
                    # A oneshot updater may remain active after it has exited.
                    require(
                        read("systemctl", "show", "-p", "SubState", "--value", unit)
                        == "exited",
                        "busy",
                    )
        files = {}
        for path in legacy_paths(manager):
            if path.is_symlink():
                files[str(path)] = ["link", os.readlink(path)]
            elif path.exists():
                info = path.stat()
                require(
                    not path.is_mount()
                    and (path.is_file() or path == manager["LEGACY_CACHE"]),
                    "conflict",
                )
                files[str(path)] = [info.st_ino, info.st_size, info.st_mtime_ns]
    except Stop:
        raise
    except Exception:
        raise Stop("blocklist_check") from None
    parts = []
    if table:
        parts.append("blocklist_table")
    if units:
        parts.append("blocklist_units")
    if files:
        parts.append("blocklist_files")
    proof = json.dumps(["blocklist", ssh, table, units, active, files], sort_keys=True)
    return dict(
        manager=manager,
        ssh=ssh,
        table=table,
        active=active,
        parts=parts,
        digest=hashlib.sha256(proof.encode()).hexdigest(),
    )


def apply_blocklist(plan):
    require(plan["parts"], "changed")
    manager = plan["manager"]
    directory = BACKUPS / ("blocklist-" + status["job_id"])
    try:
        directory.mkdir(mode=0o700, parents=True)
        for index, path in enumerate(legacy_paths(manager)):
            target = directory / str(index)
            if path.is_symlink() or path.is_file():
                shutil.copy2(path, target, follow_symlinks=False)
            elif path.is_dir():
                shutil.copytree(path, target, symlinks=True)
        write(directory / "table.nft", plan["table"])
        write(directory / "active.json", json.dumps(plan["active"]))
    except OSError:
        raise Stop("blocklist_backup") from None
    # A timer can fire while we copy its cache. Never remove an unreviewed table.
    require(legacy_table() == plan["table"], "changed")
    marker = Path("blocklist-restore")
    write(marker, status["job_id"])
    emit("blocklist_remove")
    try:
        manager["remove_legacy_scanner_rules"]()
        require(not any(manager["legacy_inventory"]()), "blocklist_remove")
    except Exception:
        raise Stop("blocklist_remove") from None
    require(host_ssh() == plan["ssh"], "ssh")
    await_panel()
    marker.unlink()
    emit("succeeded")


def recover_blocklist(reason="interrupted"):
    emit("rollback")
    marker = Path("blocklist-restore")
    try:
        job_id = marker.read_text()
        require(re.fullmatch(r"[a-f0-9-]{36}", job_id))
        directory = BACKUPS / ("blocklist-" + job_id)
        manager = runpy.run_path("manager")
        for index, path in enumerate(legacy_paths(manager)):
            saved = directory / str(index)
            if os.path.lexists(path):
                continue
            if saved.is_symlink() or saved.is_file():
                path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(saved, path, follow_symlinks=False)
            elif saved.is_dir():
                shutil.copytree(saved, path, symlinks=True)
        run("systemctl", "daemon-reload")
        table = directory / "table.nft"
        if table.stat().st_size and not legacy_table():
            run("nft", "-f", table)
        if "remnanode-blocklist.timer" in json.loads(
            (directory / "active.json").read_text()
        ):
            run("systemctl", "start", "remnanode-blocklist.timer")
        marker.unlink()
        status.setdefault("completed", []).append("rollback")
    except Exception:
        reason = "rollback_failed"
    emit("failed", reason=reason)
