#!/usr/bin/env python3
"""Remnanode host-side management. Never modifies panel-managed Xray profiles."""
import argparse
import contextlib
import datetime
import getpass
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = "2.3.0"
DNS_CREDENTIALS = Path("/etc/remnanode/dns-cloudflare.ini")
DEFAULT_EMAIL = ""
NODE = Path("/opt/remnanode")
STATE = Path("/etc/remnanode/config.json")
TOKEN = Path("/etc/remnanode/cloudflare.token")
SITE = Path("/var/www/remnanode")
NGINX = Path("/etc/nginx/conf.d/remnanode-site.conf")
CERTS = Path("/etc/rw-core/certs")
LE = Path("/etc/letsencrypt")
HOOK = LE / "renewal-hooks/deploy/remnanode-reload.sh"
BACKUPS = Path("/var/backups/remnanode")
REPO = "https://github.com/bypara/sleepy-cat.git"
LOADED_CERT = Path("/etc/remnanode/loaded-certificate.sha256")
CERT_MOUNTS = ["/etc/rw-core/certs:/etc/rw-core/certs:ro",
               "/etc/letsencrypt:/etc/letsencrypt:ro"]
# Removal-only migration for hosts installed by versions before 2.2.
LEGACY_UNITS = ("remnanode-blocklist.timer", "remnanode-blocklist.service")
LEGACY_FILES = (
    Path("/etc/systemd/system/remnanode-blocklist.service"),
    Path("/etc/systemd/system/remnanode-blocklist.timer"),
    Path("/etc/systemd/system/multi-user.target.wants/remnanode-blocklist.service"),
    Path("/etc/systemd/system/timers.target.wants/remnanode-blocklist.timer"),
    Path("/usr/local/sbin/remnanode-blocklist-update"),
    Path("/etc/default/remnanode-blocklist"),
)
LEGACY_CACHE = Path("/var/lib/remnanode-blocklist")


class Failure(Exception):
    pass


def say(text, kind="INFO"):
    color = {"OK": "32", "WARN": "33", "ERROR": "31", "INFO": "36"}.get(kind, "36")
    label = {"OK": "ГОТОВО", "WARN": "ВНИМАНИЕ", "ERROR": "ОШИБКА", "INFO": "ИНФО"}.get(kind, kind)
    prefix = f"\033[{color}m[{label}]\033[0m" if sys.stdout.isatty() else f"[{label}]"
    print(f"   {prefix} {text}", flush=True)


@contextlib.contextmanager
def progress(label):
    """Single renderer per operation; stop it before printing any diagnostics."""
    done = threading.Event()
    start = time.monotonic()
    def animate():
        frames = ("[>    ]", "[=>   ]", "[==>  ]", "[ ===>]", "[  ===]", "[   ==]", "[    =]")
        tick = 0
        while not done.wait(0.12):
            elapsed = int(time.monotonic() - start)
            if sys.stdout.isatty():
                sys.stdout.write(f"\r   \033[36m{frames[tick % len(frames)]}\033[0m {label} | {elapsed} с\033[K")
                sys.stdout.flush()
            elif tick % 25 == 0:
                print(f"   [ОЖИДАНИЕ] {label} ({elapsed} с)", flush=True)
            tick += 1
    say(label)
    print(f"   [ОЖИДАНИЕ] [>    ] {label} | 0 с", end="\r" if sys.stdout.isatty() else "\n", flush=True)
    thread = threading.Thread(target=animate, daemon=True)
    thread.start()
    success = False
    try:
        yield
        success = True
    finally:
        done.set()
        thread.join()
        if sys.stdout.isatty():
            print("\r\033[K", end="", flush=True)
        say(f"{label}: {'готово' if success else 'ошибка'} ({time.monotonic() - start:.1f} с)",
            "OK" if success else "ERROR")


def run(args, label=None, timeout=120, capture=True, check=True, env=None):
    def execute():
        with tempfile.TemporaryFile() as output:
            proc = subprocess.Popen([str(a) for a in args], stdin=subprocess.DEVNULL,
                                    stdout=output if capture else None,
                                    stderr=subprocess.STDOUT if capture else None,
                                    env=env, start_new_session=(os.name == "posix"))
            try:
                rc = proc.wait(timeout=timeout)
            except (subprocess.TimeoutExpired, KeyboardInterrupt) as interrupted:
                if os.name == "posix":
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(proc.pid, signal.SIGTERM)
                else:
                    proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    if os.name == "posix":
                        with contextlib.suppress(ProcessLookupError):
                            os.killpg(proc.pid, signal.SIGKILL)
                    else:
                        proc.kill()
                    proc.wait()
                if isinstance(interrupted, KeyboardInterrupt):
                    raise
                raise Failure(f"{label or args[0]} прервана или превысила лимит {timeout} с.")
            output.seek(0)
            text = output.read().decode("utf-8", "replace") if capture else ""
            if rc and check:
                # Never print compose config or environment secrets here.
                raise Failure(f"{label or args[0]} завершилась с ошибкой (код {rc}).\n" + "\n".join(text.splitlines()[-25:]))
            return rc, text
    if label:
        with progress(label):
            return execute()
    return execute()


def prompt(label, default="", secret=False):
    if not sys.stdin.isatty():
        raise Failure(f"Для «{label}» требуется интерактивный ввод. Запустите меню в терминале.")
    if secret:
        return getpass.getpass(f"   {label}: ").strip()
    return input(f"   {label}" + (f" [{default}]" if default else "") + ": ").strip() or default


def confirm(label, explicit=False):
    # ASSUME_YES intentionally does not bypass DNS takeover/restore confirmations.
    if explicit:
        return
    if prompt(label + " Введите да для подтверждения", "нет").lower() not in ("да", "yes"):
        raise Failure("Отменено. Запрошенная замена не выполнена.")


def atomic_write(path, value, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".remnanode-", dir=path.parent)
    try:
        os.chmod(name, mode)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
            out.write(value)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def legacy_inventory():
    """Inspect only the resources owned by the pre-2.2 blocklist."""
    artifacts = any(p.exists() or p.is_symlink() for p in (*LEGACY_FILES, LEGACY_CACHE))
    for path in LEGACY_FILES:
        if path.exists() and path.is_dir() and not path.is_symlink():
            raise Failure(f"На месте старого служебного файла найден каталог: {path}. Очистка остановлена.")
    if LEGACY_CACHE.exists() and not LEGACY_CACHE.is_symlink():
        if not LEGACY_CACHE.is_dir() or LEGACY_CACHE.resolve() != LEGACY_CACHE.absolute():
            raise Failure("Небезопасный путь старого кэша. Очистка остановлена.")
    loaded_units = []
    if shutil.which("systemctl"):
        for unit in LEGACY_UNITS:
            rc, output = run(["systemctl", "show", "--property=LoadState", "--property=ActiveState", unit], check=False)
            fields = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
            if rc == 0 and (fields.get("LoadState") == "loaded" or fields.get("ActiveState") in ("active", "activating", "deactivating")):
                loaded_units.append(unit)
    table_exists = False
    if shutil.which("nft"):
        rc, output = run(["nft", "list", "tables"], check=False)
        if rc:
            raise Failure("Не удалось проверить старый фильтр nftables. Нужен root и доступ к firewall хоста; правила не изменены.")
        table_exists = bool(re.search(r"^table inet remnanode_blocklist\s*$", output, re.M))
    elif artifacts or loaded_units:
        raise Failure("Для проверки и удаления старого фильтра нужна утилита nft. Установите пакет nftables и повторите запуск меню.")
    return artifacts, loaded_units, table_exists


def remove_legacy_scanner_rules():
    """Remove only this installer's old resources; never flush the host ruleset."""
    artifacts, loaded_units, table_exists = legacy_inventory()
    if not (artifacts or loaded_units or table_exists):
        return False
    with progress("Удаление старой блокировки сканеров"):
        # Stop periodic and in-flight updates before deleting their table/files.
        for unit in loaded_units:
            run(["systemctl", "stop", unit])
            run(["systemctl", "disable", unit])
        if loaded_units:
            # ExecStop can already have removed the table.
            table_exists = legacy_inventory()[2]
        if table_exists:
            run(["nft", "delete", "table", "inet", "remnanode_blocklist"])
        for path in LEGACY_FILES:
            path.unlink(missing_ok=True)
        if LEGACY_CACHE.is_symlink():
            LEGACY_CACHE.unlink()
        elif LEGACY_CACHE.exists():
            shutil.rmtree(LEGACY_CACHE)
        if artifacts or loaded_units:
            run(["systemctl", "daemon-reload"])
    say("Прежний фильтр, его таймер, файлы и кэш удалены. UFW и другие таблицы nftables сохранены.", "OK")
    return True


def load_state():
    if STATE.exists():
        data = json.loads(STATE.read_text())
        if data.get("version") != 1:
            raise Failure("Неподдерживаемая версия конфигурации.")
        return data
    return {"version": 1, "mode": "plain", "transport": "reality", "domain": "",
            "email": DEFAULT_EMAIL, "panel_ip": "", "node_port": 2222,
            "local_port": 8443, "ipv6": False, "udp": False,
            "repo": REPO, "site_ref": "HEAD", "site_subdir": ".", "cloudflare": False}


def save_state(data):
    atomic_write(STATE, json.dumps(data, indent=2) + "\n")


def hostname(value):
    value = value.strip().rstrip(".").lower()
    if len(value) > 253 or "." not in value or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in value.split(".")):
        raise Failure("Введите полное имя домена латиницей, например nl2.huntcdn.com, без https://, пути и маски.")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise Failure("Укажите домен, а не IP-адрес.")


def ipv4(value, public=False):
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        raise Failure("Некорректный IPv4-адрес.") from None
    if public and not address.is_global:
        raise Failure("Для DNS нужен публичный IPv4-адрес.")
    return str(address)


def public_ip():
    for url in ("https://api4.ipify.org", "https://ipv4.icanhazip.com"):
        try:
            with urllib.request.urlopen(url, timeout=8) as response:
                return ipv4(response.read(100).decode().strip(), public=True)
        except (OSError, Failure):
            pass
    raise Failure("Не удалось определить публичный IPv4. Задайте адрес вручную.")


class Cloudflare:
    def __init__(self, token):
        if not token or any(c.isspace() for c in token):
            raise Failure("Токен Cloudflare API пуст или содержит недопустимые символы.")
        self.token = token

    def api(self, method, path, data=None, query=None):
        url = "https://api.cloudflare.com/client/v4" + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        request = urllib.request.Request(url, method=method,
            data=json.dumps(data).encode() if data is not None else None,
            headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=25) as response:
                result = json.load(response)
        except urllib.error.HTTPError as error:
            diagnosing("cf_access")
            raise Failure(f"Cloudflare вернул HTTP {error.code}. Проверьте права токена, доступ к зоне и конфликты записей.") from None
        except (OSError, ValueError):
            raise Failure("Запрос Cloudflare не выполнен или истёк тайм-аут. Повторная запись автоматически не выполнялась.") from None
        if not result.get("success"):
            codes = ", ".join(str(e.get("code", "unknown")) for e in result.get("errors", []))
            raise Failure(f"Cloudflare отклонил операцию (коды: {codes}).")
        return result

    def zone(self, domain):
        # Most-specific accessible zone wins, including delegated subdomain zones.
        parts = domain.split(".")
        for start in range(len(parts) - 1):
            candidate = ".".join(parts[start:])
            zones = self.api("GET", "/zones", query={"name": candidate, "per_page": 50})["result"]
            exact = [z for z in zones if z["name"].lower() == candidate]
            if len(exact) > 1:
                raise Failure("Найдено несколько одинаковых зон Cloudflare. Ограничьте токен нужным аккаунтом и зоной.")
            if exact:
                if exact[0].get("status") != "active":
                    raise Failure(f"Зона {candidate} не активна в Cloudflare.")
                return exact[0]
        raise Failure("Не найдена доступная активная зона. Для нужного домена требуются права Zone Read и DNS Edit.")

    def records(self, zone_id, domain):
        records, page = [], 1
        while True:
            result = self.api("GET", f"/zones/{zone_id}/dns_records",
                              query={"name": domain, "per_page": 100, "page": page})
            records.extend(r for r in result["result"] if r["name"].rstrip(".").lower() == domain)
            if page >= result.get("result_info", {}).get("total_pages", 1):
                return records
            page += 1


def cf_client():
    value = sys.stdin.readline().strip() if os.environ.get("NM_TOKEN_STDIN") else os.environ.get("CF_API_TOKEN", "")
    if not value and TOKEN.exists():
        value = TOKEN.read_text().strip()
    if not value:
        value = prompt("Токен Cloudflare API (не сохраняется)", secret=True)
    return Cloudflare(value)


def describe_records(records):
    for record in records:
        say(f"{record['type']} {record['name']} -> {record['content']} | "
            f"{'проксируется' if record.get('proxied') else 'без проксирования'} | ID={record['id']}", "WARN")


def dns_set(cf, domain, address, replace=False, record_id=None):
    with progress("Поиск зоны Cloudflare и существующих DNS-записей"):
        zone = cf.zone(domain)
        records = cf.records(zone["id"], domain)
    say(f"Выбрана зона: {zone['name']}")
    aliases = [r for r in records if r["type"] == "CNAME"]
    if aliases:
        describe_records(aliases)
        raise Failure("Домен занят CNAME-записью. Она не удалена. Выберите другое имя или устраните конфликт вручную.")
    addresses = [r for r in records if r["type"] == "A"]
    if len(addresses) > 1 and not record_id:
        describe_records(addresses)
        raise Failure("Найдено несколько A-записей. Укажите ID конкретной записи в меню; остальные останутся без изменений.")
    selected = next((r for r in addresses if r["id"] == record_id), None) if record_id else (addresses[0] if addresses else None)
    if record_id and not selected:
        raise Failure("Указанный ID не принадлежит A-записи этого домена.")
    if selected and selected["content"] == address and not selected.get("proxied"):
        say("В DNS уже указан этот IP, проксирование выключено. Изменений нет.", "OK")
    else:
        if selected:
            describe_records([selected])
            confirm(f"Заменить показанную A-запись на {address} и выключить проксирование?", replace)
            # Re-read immediately before writing; abort if an administrator changed it.
            fresh = cf.api("GET", f"/zones/{zone['id']}/dns_records/{selected['id']}")["result"]
            if any(fresh.get(k) != selected.get(k) for k in ("type", "name", "content", "proxied", "modified_on")):
                raise Failure("DNS изменился во время подтверждения. Повторите действие и проверьте новую запись.")
        elif records:
            describe_records(records)
            confirm(f"У домена уже есть DNS-записи. Добавить A-запись на {address}?", replace)
        body = {"type": "A", "name": domain, "content": address,
                "ttl": selected.get("ttl", 1) if selected else 1, "proxied": False}
        with progress("Сохранение A-записи без проксирования"):
            if selected:
                saved = cf.api("PATCH", f"/zones/{zone['id']}/dns_records/{selected['id']}", body)["result"]
            else:
                saved = cf.api("POST", f"/zones/{zone['id']}/dns_records", body)["result"]
        say(f"A {domain} -> {address} | без проксирования | ID={saved['id']}", "OK")
    if any(r["type"] == "AAAA" for r in records):
        say("Есть AAAA-записи: они НЕ изменены. Исправьте или удалите их, если IPv6 на ноде выключен.", "WARN")
    return zone["id"]


def read_compose():
    try:
        import yaml
    except ImportError:
        raise Failure("Сначала установите python3-yaml: apt-get install -y python3-yaml") from None
    path = NODE / "docker-compose.yml"
    if not path.is_file():
        raise Failure("Compose-файл ноды отсутствует. Сначала установите ноду.")
    document = yaml.safe_load(path.read_text())
    matches = [(name, service) for name, service in document.get("services", {}).items()
               if service.get("container_name") == "remnanode" or str(service.get("image", "")).startswith("remnawave/node:")]
    if len(matches) != 1:
        raise Failure("Не удалось однозначно определить сервис Remnawave Node в Compose.")
    name, service = matches[0]
    if service.get("network_mode") != "host":
        raise Failure("Требуется network_mode: host. Существующая сеть не изменена.")
    return yaml, document, name, service


def compose(*args, label=None, timeout=180, capture=True, check=True, path=None):
    return run(["docker", "compose", "--project-directory", NODE, "-f", path or NODE / "docker-compose.yml", *args],
               label, timeout, capture, check)


def mount_target(mount):
    return mount.get("target") if isinstance(mount, dict) else str(mount).split(":")[1] if ":" in str(mount) else str(mount)


def patch_compose():
    yaml, doc, name, service = read_compose()
    volumes = service.setdefault("volumes", [])
    for desired in CERT_MOUNTS:
        target = mount_target(desired)
        existing = [v for v in volumes if mount_target(v) == target]
        if existing and existing != [desired]:
            raise Failure(f"Путь {target} занят существующим mount. Он не перезаписан; устраните конфликт вручную.")
        if not existing:
            volumes.append(desired)
    candidate = NODE / ".remnanode-compose.candidate.yml"
    atomic_write(candidate, yaml.safe_dump(doc, sort_keys=False), 0o640)
    try:
        compose("config", "--quiet", label="Проверка mounts сертификатов в Compose", path=candidate)
        os.replace(candidate, NODE / "docker-compose.yml")
        compose("up", "-d", "--no-deps", name, label="Подключение сертификатов к ноде")
    finally:
        candidate.unlink(missing_ok=True)


def cert_links(domain):
    CERTS.mkdir(parents=True, exist_ok=True)
    os.chmod(CERTS, 0o700)
    for name in ("fullchain.pem", "privkey.pem"):
        destination = CERTS / name
        target = LE / "live" / domain / name
        if not target.is_file():
            raise Failure(f"Файл сертификата отсутствует: {target}")
        temporary = CERTS / ("." + name + ".new")
        temporary.unlink(missing_ok=True)
        temporary.symlink_to(target)
        os.replace(temporary, destination)


def nginx_config(data, bootstrap=False):
    domain, port = hostname(data["domain"]), int(data["local_port"])
    v6 = "\n    listen [::]:80;" if data.get("ipv6") else ""
    result = f"""# Managed by remnanode. Public 443 belongs to panel-managed Xray.
server {{
    listen 80;{v6}
    server_name {domain};
    if ($host != {domain}) {{ return 444; }}
    location ^~ /.well-known/acme-challenge/ {{
        root /var/lib/remnanode-acme;
        default_type text/plain;
        try_files $uri =404;
    }}
    location / {{ return 301 https://{domain}$request_uri; }}
}}
"""
    if bootstrap:
        return result
    tls = data["transport"] == "reality"
    result += f"""
server {{
    listen 127.0.0.1:{port}{' ssl http2' if tls else ''};
    server_name {domain};
    server_tokens off;
    root /var/www/remnanode/current;
    index index.html;
    if ($host != {domain}) {{ return 444; }}
    access_log /var/log/nginx/remnanode-access.log;
    error_log /var/log/nginx/remnanode-error.log;
    add_header X-Content-Type-Options nosniff always;
    location ~ /\\. {{ deny all; }}
    location / {{ try_files $uri $uri/ =404; }}
"""
    if tls:
        result += """    ssl_certificate /etc/rw-core/certs/fullchain.pem;
    ssl_certificate_key /etc/rw-core/certs/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:RemnanodeTLS:10m;
"""
    return result + "}\n"


def apply_nginx(text):
    previous = NGINX.read_text() if NGINX.exists() else None
    atomic_write(NGINX, text, 0o644)
    try:
        run(["nginx", "-t"], "Проверка конфигурации nginx")
        run(["systemctl", "enable", "--now", "nginx"], "Запуск nginx")
        run(["systemctl", "reload", "nginx"], "Перезагрузка конфигурации nginx")
    except BaseException:
        if previous is None:
            NGINX.unlink(missing_ok=True)
        else:
            atomic_write(NGINX, previous, 0o644)
        run(["nginx", "-t"], check=False)
        run(["systemctl", "reload", "nginx"], check=False)
        raise


def validate_site_tree(root):
    files, total = 0, 0
    for path in root.rglob("*"):
        if path.is_symlink():
            raise Failure("В сайте есть симлинки; публикация отклонена.")
        if path.is_file():
            files += 1
            total += path.stat().st_size
            if path.name.startswith(".") or path.suffix.lower() in (".pem", ".key", ".env"):
                raise Failure(f"В сайте найден потенциально секретный файл: {path.name}")
        if files > 20000 or total > 150 * 1024 * 1024:
            raise Failure("Сайт превышает ограничение: 20 000 файлов или 150 МиБ.")
    if not (root / "index.html").is_file():
        raise Failure("В сайте нет index.html. Укажите каталог готовой статической сборки.")
    html = (root / "index.html").read_text(encoding="utf-8", errors="replace")
    if re.search(r'(?:src|href)=[\"\'][^\"\']*\.(?:tsx?|jsx|vue|svelte)(?:[?#][^\"\']*)?[\"\']', html):
        raise Failure("Найден несобранный frontend. Опубликуйте готовую сборку или выберите каталог dist. Код репозитория не запускался.")


def site_update(data, ref=None, subdir=None, persist=True):
    chosen_ref = ref or data.get("site_ref", "HEAD")
    if chosen_ref.startswith("-") or not re.fullmatch(r"[A-Za-z0-9_./-]+", chosen_ref) or ".." in chosen_ref:
        raise Failure("Некорректная ссылка Git. Укажите ветку, тег или SHA коммита.")
    chosen_dir = subdir if subdir is not None else data.get("site_subdir", ".")
    relative = PurePosixPath(chosen_dir)
    if relative.is_absolute() or ".." in relative.parts:
        raise Failure("Каталог сайта должен находиться внутри репозитория.")
    SITE.mkdir(parents=True, exist_ok=True)
    os.chmod(SITE, 0o755)
    release = SITE / ("release-" + datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f"))
    release.mkdir(mode=0o755)
    release.chmod(0o755)
    try:
        with tempfile.TemporaryDirectory(prefix="remnanode-site-") as work:
            work = Path(work)
            git_env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null")
            run(["git", "-c", "core.hooksPath=/dev/null", "init", "--quiet", work], "Подготовка загрузки сайта", env=git_env)
            run(["git", "-C", work, "-c", "core.hooksPath=/dev/null", "fetch", "--depth=1", REPO, chosen_ref],
                "Загрузка sleepy-cat из GitHub", timeout=180, env=git_env)
            _, commit = run(["git", "-C", work, "rev-parse", "FETCH_HEAD"], env=git_env)
            archive = work / "site.tar"
            run(["git", "-C", work, "archive", "--format=tar", f"--output={archive}", "FETCH_HEAD"],
                "Подготовка статических файлов сайта", env=git_env)
            unpacked = work / "unpacked"
            unpacked.mkdir()
            with tarfile.open(archive) as source:
                members = source.getmembers()
                if len(members) > 20000 or sum(m.size for m in members) > 150 * 1024 * 1024:
                    raise Failure("Архив сайта превышает ограничение: 20 000 файлов или 150 МиБ.")
                for member in members:
                    p = PurePosixPath(member.name)
                    if p.is_absolute() or ".." in p.parts or not (member.isfile() or member.isdir()):
                        raise Failure("В архиве сайта найден небезопасный объект.")
                    if member.size > 50 * 1024 * 1024:
                        raise Failure("Размер файла сайта превышает 50 МиБ.")
                # Extract only checked regular files/directories, without permissions from Git.
                for member in members:
                    dest = unpacked / member.name
                    if member.isdir():
                        dest.mkdir(parents=True, exist_ok=True)
                    else:
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        with source.extractfile(member) as incoming, dest.open("wb") as outgoing:
                            shutil.copyfileobj(incoming, outgoing)
            root = unpacked / relative
            # Do not publish repository metadata, CI, dependency manifests or docs.
            # Symlinks were already rejected before any archive extraction.
            for path in sorted(root.rglob("*"), key=lambda p: len(p.parts), reverse=True):
                if path.name.startswith(".") or path.name in ("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "README.md", "LICENSE"):
                    if path.is_dir():
                        shutil.rmtree(path)
                    else:
                        path.unlink()
            # Git metadata is never published. Only ready-built static content is used.
            validate_site_tree(root)
            shutil.copytree(root, release, dirs_exist_ok=True)
        for path in release.rglob("*"):
            os.chmod(path, 0o755 if path.is_dir() else 0o644)
        pointer = SITE / ".current.new"
        pointer.unlink(missing_ok=True)
        pointer.symlink_to(release.name)
        if (SITE / "current").exists() and not (SITE / "current").is_symlink():
            raise Failure("Текущий каталог сайта не является управляемым симлинком.")
        os.replace(pointer, SITE / "current")
        data.update(site_commit=commit.strip(), site_ref=chosen_ref, site_subdir=chosen_dir)
        if persist:
            save_state(data)
        say(f"Сайт опубликован, коммит {commit.strip()[:12]}. Предыдущие версии сохранены.", "OK")
    except BaseException:
        if release.exists() and (SITE / "current").resolve() != release:
            shutil.rmtree(release)
        raise


def install_hook():
    atomic_write(HOOK, """#!/usr/bin/env bash
set -Eeuo pipefail
# Only our lineage is processed; certificates of other applications are untouched.
exec /usr/local/sbin/remnanode cert deploy --lineage "${RENEWED_LINEAGE:?}"
""", 0o700)
    atomic_write(Path("/etc/systemd/system/remnanode-cert-renew.service"), """[Unit]
Description=Renew the Remnanode website certificate
Wants=network-online.target
After=network-online.target nginx.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/remnanode cert renew
TimeoutStartSec=600
""", 0o644)
    atomic_write(Path("/etc/systemd/system/remnanode-cert-renew.timer"), """[Unit]
Description=Periodically renew the Remnanode website certificate
[Timer]
OnCalendar=*-*-* 03,15:00:00
RandomizedDelaySec=1h
Persistent=true
[Install]
WantedBy=timers.target
""", 0o644)
    run(["systemctl", "daemon-reload"], "Регистрация таймера продления сертификата")
    run(["systemctl", "enable", "--now", "remnanode-cert-renew.timer"], "Включение автоматического продления сертификата")


def cert_deploy(data, lineage):
    expected = LE / "live" / hostname(data["domain"])
    if Path(lineage).resolve() != expected.resolve():
        return  # A global Certbot deploy hook may receive another site's lineage.
    if data["mode"] != "selfsteal":
        return
    with progress("Обновление симлинков сертификата"):
        cert_links(data["domain"])
    fingerprint = hashlib.sha256((CERTS / "fullchain.pem").read_bytes()).hexdigest()
    if LOADED_CERT.exists() and LOADED_CERT.read_text().strip() == fingerprint:
        say("Этот сертификат уже загружен. Перезагрузка не требуется.", "OK")
        return
    if NGINX.exists():
        run(["nginx", "-t"], "Проверка nginx после продления сертификата")
        run(["systemctl", "reload", "nginx"], "Загрузка обновлённого сертификата nginx")
    if data["mode"] == "selfsteal" and data["transport"] == "tls":
        # Do not assume Xray hot-reloads certificate files across all core versions.
        _, _, name, _ = read_compose()
        compose("restart", name, label="Загрузка обновлённого TLS-сертификата Xray")
        say("TLS-нода перезапущена; активные клиенты могут кратковременно переподключиться.", "WARN")
    atomic_write(LOADED_CERT, fingerprint + "\n")


def wait_dns(domain, address, seconds=180, ipv6_enabled=False):
    local_v6 = set()
    if ipv6_enabled:
        _, addresses = run(["ip", "-6", "-o", "addr", "show", "scope", "global"])
        local_v6 = {str(ipaddress.IPv6Address(value)) for value in re.findall(r"\binet6\s+([^/\s]+)/", addresses)}
    with progress("Ожидание DNS-записи на IP этой ноды"):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            # Explicit public resolver checks avoid trusting stale local /etc/hosts.
            good = True
            for resolver in ("1.1.1.1", "8.8.8.8"):
                _, a = run(["dig", "+short", "+time=2", "+tries=1", "@" + resolver, domain, "A"], check=False)
                _, aaaa = run(["dig", "+short", "+time=2", "+tries=1", "@" + resolver, domain, "AAAA"], check=False)
                if aaaa.strip():
                    diagnosing("dns_ipv6")
                    try:
                        remote_v6 = {str(ipaddress.IPv6Address(value)) for value in aaaa.split()}
                    except ValueError:
                        raise Failure("Неожиданный ответ AAAA. Проверьте публичные IPv6-записи.") from None
                    if not ipv6_enabled or not remote_v6.issubset(local_v6):
                        raise Failure("AAAA-записи не соответствуют включённому IPv6-интерфейсу ноды. Исправьте их до выдачи сертификата; установщик их не удаляет.")
                diagnosing("dns_mismatch")
                if set(a.split()) != {address}:
                    good = False
            if good:
                return
            time.sleep(3)
    raise Failure("DNS ещё не обновился на этот IP. Подождите и повторите включение режима с сайтом. Нода не перенастроена.")


def ensure_local_port(port):
    with socket.socket() as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            raise Failure(f"Локальный порт {port} занят. Выберите другой порт или остановите конфликтующий сервис.") from None


def installation_step(stage):
    if os.environ.get("NM_TOKEN_STDIN") == "1":
        with Path("/opt/nodemonitor/updates/application/site.steps").open("a") as out:
            out.write(stage + "\n")


# Only fixed diagnostics cross the process boundary. Never relay provider output.
failure_code = "nginx"


def diagnosing(code):
    global failure_code
    failure_code = code


def cert_error(message, method):
    msg = message.lower()
    if any(v in msg for v in ("rate limit", "ratelimited", "too many ", "retry after")):
        return "acme_limit"
    if "invalidcontact" in msg or "invalid contact" in msg or "invalid email" in msg:
        return "acme_contact"
    if method == "dns-01":
        if "cloudflare" in msg or "credentials" in msg or "unrecognized arguments" in msg:
            return "cf_plugin"
        if "challenge" in msg or "txt record" in msg or "nxdomain" in msg:
            return "dns_challenge"
    else:
        if "timeout during connect" in msg or "connection refused" in msg:
            return "http_timeout"
        if "challenge" in msg or "invalid response" in msg:
            return "http_challenge"
    return "certificate"


def request_certificate(data, cf):
    method = data["acme"]
    domain = data["domain"]
    method_args = ["--webroot", "-w", "/var/lib/remnanode-acme"]
    previous = None
    if method == "dns-01":
        if not cf or not re.fullmatch(r"[a-zA-Z0-9._-]{10,512}", cf.token):
            raise Failure("Проверьте токен Cloudflare для DNS-01.")
        if DNS_CREDENTIALS.is_symlink():
            raise Failure("Файл учётных данных должен быть обычным файлом.")
        if DNS_CREDENTIALS.exists():
            previous = DNS_CREDENTIALS.read_bytes()
        atomic_write(DNS_CREDENTIALS, "dns_cloudflare_api_token = " + cf.token + "\n")
        method_args = ["--dns-cloudflare", "--dns-cloudflare-credentials", str(DNS_CREDENTIALS),
                       "--dns-cloudflare-propagation-seconds", "30"]
    try:
        # Certbot persists the authenticator and credential path for unattended renewals.
        run(["certbot", "certonly", *method_args, "--non-interactive", "--agree-tos",
             "--email", data["email"], "--cert-name", domain, "-d", domain, "--keep-until-expiring"],
            "Получение сертификата Let's Encrypt (" + method.upper() + ")", timeout=300)
    except BaseException as error:
        diagnosing(cert_error(str(error), method))
        if method == "dns-01":
            if previous is None:
                DNS_CREDENTIALS.unlink(missing_ok=True)
            else:
                atomic_write(DNS_CREDENTIALS, previous.decode())
        raise


def enable(data, args):
    read_compose()  # Refuse unknown installations before any external change.
    proposed = dict(data)
    proposed["domain"] = hostname(args.domain or data.get("domain") or prompt("Полное имя домена"))
    proposed["email"] = args.email or data.get("email") or DEFAULT_EMAIL
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", proposed["email"]):
        raise Failure("Требуется корректный контактный email.")
    proposed["transport"] = args.transport or data.get("transport", "reality")
    proposed["local_port"] = args.local_port or (8443 if proposed["transport"] == "reality" else 8080)
    if not 1024 <= proposed["local_port"] <= 65535 or proposed["local_port"] in (80, 443, int(data["node_port"])):
        raise Failure("Локальный порт сайта должен быть 1024–65535 и отличаться от клиентского порта и порта API.")
    if data.get("mode") == "selfsteal" and any(proposed[k] != data[k] for k in ("domain", "transport", "local_port")):
        confirm("Смена домена, транспорта или порта требует согласованного изменения в панели. Продолжить?", getattr(args, "panel_updated", False))
    if not (NGINX.exists() and proposed["local_port"] == data.get("local_port")):
        ensure_local_port(proposed["local_port"])
    _, listeners = run(["ss", "-ltnp", "sport = :80"], label="Проверка доступности HTTP-порта")
    if any("nginx" not in line for line in listeners.splitlines()[1:] if line.strip()):
        raise Failure("TCP/80 занят другим сервисом. Этот сервис не остановлен.")
    if shutil.which("nginx"):
        rc, existing_nginx = run(["nginx", "-T"], check=False)
        if rc:
            raise Failure("Существующая конфигурация nginx некорректна. Исправьте её до включения сайта.")
        current_file = ""
        for line in existing_nginx.splitlines():
            if line.startswith("# configuration file "):
                current_file = line[21:].rstrip(":")
            if re.search(r"\bserver_name\b", line) and re.search(r"(?:^|\s)" + re.escape(proposed["domain"]) + r"(?=\s|;)", line) and current_file != str(NGINX):
                raise Failure("Домен уже используется другим виртуальным хостом nginx. Его настройки не изменены.")
    use_cf = (args.cloudflare or data.get("cloudflare", False)) and not getattr(args, "manual_dns", False)
    method = args.acme if args.acme != "auto" else ("dns-01" if use_cf else "http-01")
    if method == "dns-01" and not use_cf:
        raise Failure("DNS-01 требует Cloudflare.")
    proposed["acme"] = method
    snapshot = backup(data)
    say(f"Копия для восстановления: {snapshot}")
    diagnosing("site_packages")
    run(["apt-get", "-o", "Dpkg::Use-Pty=0", "install", "-y", "nginx", "certbot", "git", "dnsutils", "python3-yaml",
         *(["python3-certbot-dns-cloudflare"] if method == "dns-01" else [])],
        "Установка инструментов для сайта и сертификата", timeout=600,
        env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"))
    diagnosing("public_ip")
    with progress("Определение публичного IPv4 ноды"):
        address = ipv4(args.ip, public=True) if args.ip else public_ip()
    proposed["dns_ip"] = address
    cf = None
    proposed["cloudflare"] = bool(use_cf)
    installation_step("dns")
    if use_cf:
        diagnosing("cf_record")
        cf = cf_client()
        proposed["zone_id"] = dns_set(cf, proposed["domain"], address, args.replace_dns)
        proposed["cloudflare"] = True
    else:
        say(f"Создайте A-запись без проксирования: {proposed['domain']} -> {address}")
    diagnosing("dns_mismatch")
    wait_dns(proposed["domain"], address, ipv6_enabled=proposed.get("ipv6", False))
    previous_nginx = NGINX.read_text() if NGINX.exists() else None
    previous_compose = (NODE / "docker-compose.yml").read_text()
    previous_site = os.readlink(SITE / "current") if (SITE / "current").is_symlink() else None
    previous_links = {name: os.readlink(CERTS / name) if (CERTS / name).is_symlink() else None
                      for name in ("fullchain.pem", "privkey.pem")}
    for name, previous in previous_links.items():
        if previous is None and (CERTS / name).exists():
            raise Failure(f"По пути {CERTS / name} есть сторонний файл сертификата; он не заменён.")
    # Persist the requested setup only after its local services validate.
    try:
        installation_step("website")
        diagnosing("site_files")
        site_update(proposed, args.ref, args.site_subdir, persist=False)
        diagnosing("nginx")
        # Package nginx defaults are not deleted; same-port nginx vhosts can coexist.
        run(["ufw", "allow", "proto", "tcp", "from", "0.0.0.0/0", "to", "any", "port", "80", "comment", "Remnanode ACME"],
            "Открытие HTTP по IPv4 для проверки сертификата")
        if proposed.get("ipv6"):
            run(["ufw", "allow", "proto", "tcp", "from", "::/0", "to", "any", "port", "80", "comment", "Remnanode ACME"],
                "Открытие HTTP по IPv6 для проверки сертификата")
        certificate_ready = all((CERTS / name).is_file() and (CERTS / name).is_symlink()
            and (CERTS / name).resolve() == (LE / "live" / proposed["domain"] / name).resolve()
            for name in ("fullchain.pem", "privkey.pem"))
        apply_nginx(nginx_config(proposed, bootstrap=not certificate_ready))
        installation_step("certificate")
        diagnosing("certificate")
        request_certificate(proposed, cf)
        installation_step("linking")
        diagnosing("cert_mount")
        with progress("Подключение сертификатов в /etc/rw-core/certs"):
            cert_links(proposed["domain"])
        patch_compose()
        diagnosing("nginx")
        apply_nginx(nginx_config(proposed))
        proposed["mode"] = "selfsteal"
        diagnosing("renewal")
        save_state(proposed)
        install_hook()
        # nginx was just reloaded; mounts were already applied to the node.
        atomic_write(LOADED_CERT, hashlib.sha256((CERTS / "fullchain.pem").read_bytes()).hexdigest() + "\n")
    except BaseException:
        # Leave externally changed DNS intact, but do not leave a broken nginx config.
        if previous_nginx is None:
            NGINX.unlink(missing_ok=True)
        else:
            atomic_write(NGINX, previous_nginx, 0o644)
        current = SITE / "current"
        if current.is_symlink():
            current.unlink()
        if previous_site is not None:
            current.symlink_to(previous_site)
        for name, previous in previous_links.items():
            link = CERTS / name
            if link.is_symlink():
                link.unlink()
            if previous is not None:
                link.symlink_to(previous)
        if (NODE / "docker-compose.yml").read_text() != previous_compose:
            atomic_write(NODE / "docker-compose.yml", previous_compose, 0o640)
            compose("up", "-d", label="Восстановление предыдущей конфигурации ноды", check=False)
        save_state(data)
        run(["systemctl", "reload", "nginx"], check=False)
        say(f"Настройка не завершена. Резервная копия: {snapshot}. Изменения DNS автоматически не откатываются.", "WARN")
        raise
    say("Сайт на сервере настроен. Публичный порт 443 остаётся за Xray; профиль панели не изменён.", "OK")


def disable(data, acknowledged):
    if data["mode"] == "plain":
        say("Режим с сайтом уже выключен. Изменений нет.", "OK")
        return
    confirm("Сначала уберите использование локального сайта в панели. Это уже сделано?", acknowledged)
    backup(data)
    old = NGINX.read_text() if NGINX.exists() else None
    NGINX.unlink(missing_ok=True)
    try:
        run(["nginx", "-t"], "Проверка nginx без сайта-заглушки")
        run(["systemctl", "reload", "nginx"], "Отключение локального сайта")
    except BaseException:
        if old is not None:
            atomic_write(NGINX, old, 0o644)
        raise
    run(["systemctl", "disable", "--now", "remnanode-cert-renew.timer"], "Отключение таймера продления этой ноды", check=False)
    data["mode"] = "plain"
    save_state(data)
    say("Включён обычный режим. Сертификаты, версии сайта и DNS сохранены; другие сайты nginx не затронуты.", "OK")


def backup_sources(data):
    sources = [NODE, STATE, NGINX, SITE, CERTS, HOOK,
               Path("/etc/systemd/system/remnanode-cert-renew.service"),
               Path("/etc/systemd/system/remnanode-cert-renew.timer")]
    if data.get("domain"):
        domain = hostname(data["domain"])
        sources.extend([LE / "live" / domain, LE / "archive" / domain, LE / "renewal" / (domain + ".conf")])
    return sources


def owned_optional_files():
    return [NGINX, HOOK, Path("/etc/systemd/system/remnanode-cert-renew.service"),
            Path("/etc/systemd/system/remnanode-cert-renew.timer")]


def backup(data):
    BACKUPS.mkdir(parents=True, exist_ok=True)
    os.chmod(BACKUPS, 0o700)
    dest = BACKUPS / ("remnanode-" + datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f") + ".tar.gz")
    with progress("Резервное копирование ноды и сайта"):
        with tarfile.open(dest, "w:gz", dereference=False) as out:
            manifest = json.dumps({"format": 1, "domain": data.get("domain", ""),
                "absent_files": [p.as_posix().lstrip("/") for p in owned_optional_files() if not p.exists()]}).encode()
            meta = tarfile.TarInfo("remnanode-backup-manifest.json")
            meta.size, meta.mode = len(manifest), 0o600
            out.addfile(meta, io.BytesIO(manifest))
            for source in backup_sources(data):
                if source.exists() or source.is_symlink():
                    out.add(source, arcname=source.as_posix().lstrip("/"))
        os.chmod(dest, 0o600)
    say(f"Копия: {dest}. Содержит секрет ноды и ключ сертификата; токен Cloudflare не включён.", "WARN")
    return dest


def safe_restore_members(archive):
    members = archive.getmembers()
    allowed_roots = ("opt/remnanode", "var/www/remnanode", "etc/rw-core/certs")
    allowed_files = {"remnanode-backup-manifest.json", "etc/remnanode/config.json", "etc/nginx/conf.d/remnanode-site.conf",
                     "etc/letsencrypt/renewal-hooks/deploy/remnanode-reload.sh",
                     "etc/systemd/system/remnanode-cert-renew.service", "etc/systemd/system/remnanode-cert-renew.timer"}
    total = 0
    names = set()
    for m in members:
        if m.name in names:
            raise Failure("В архиве есть повторяющиеся пути; восстановление отклонено.")
        names.add(m.name)
        p = PurePosixPath(m.name)
        if p.is_absolute() or ".." in p.parts or not (m.isfile() or m.isdir() or m.issym()):
            raise Failure("В архиве найден небезопасный объект; восстановление отклонено.")
        allowed = m.name in allowed_files or any(m.name == root or m.name.startswith(root + "/") for root in allowed_roots)
        if m.name.startswith("etc/letsencrypt/"):
            parts = p.parts
            allowed = allowed or (len(parts) >= 4 and parts[2] in ("live", "archive") and hostname(parts[3]) == parts[3])
            allowed = allowed or (len(parts) == 4 and parts[2] == "renewal" and parts[3].endswith(".conf") and hostname(parts[3][:-5]) == parts[3][:-5])
        if not allowed:
            raise Failure(f"Архив затрагивает неуправляемый путь: {m.name}")
        if m.issym():
            # Only the two known managed symlink patterns are accepted.
            valid = (m.name == "var/www/remnanode/current" and re.fullmatch(r"release-[0-9-]+", m.linkname))
            if m.name in ("etc/rw-core/certs/fullchain.pem", "etc/rw-core/certs/privkey.pem"):
                target = PurePosixPath(m.linkname)
                valid = len(target.parts) == 6 and target.parts[:4] == ("/", "etc", "letsencrypt", "live") and target.name == p.name
            if m.name.startswith("etc/letsencrypt/live/"):
                target = PurePosixPath(m.linkname)
                valid = len(target.parts) == 5 and target.parts[:3] == ("..", "..", "archive") and target.parts[3] == p.parts[3] and re.fullmatch(r"(?:cert|chain|fullchain|privkey)[0-9]+\.pem", target.name)
            if not valid:
                raise Failure("В архиве неизвестный симлинк; восстановление отклонено.")
        total += m.size
    if len(members) > 100000 or total > 1024 * 1024 * 1024:
        raise Failure("Архив превышает безопасные ограничения восстановления.")
    symlink_names = {m.name for m in members if m.issym()}
    if any(any(parent.as_posix() in symlink_names for parent in PurePosixPath(m.name).parents) for m in members):
        raise Failure("Архив пытается записать файл через симлинк; восстановление отклонено.")
    return members


def restore(data, path, acknowledged):
    with tarfile.open(path, "r:gz") as archive:
        members = safe_restore_members(archive)
        try:
            metadata = archive.getmember("remnanode-backup-manifest.json")
        except KeyError:
            raise Failure("В архиве отсутствует описание резервной копии.") from None
        if not metadata.isfile() or metadata.size > 65536:
            raise Failure("Некорректное описание резервной копии.")
        manifest = json.load(archive.extractfile(metadata))
        if manifest.get("format") != 1:
            raise Failure("Неподдерживаемый формат резервной копии.")
        domain = hostname(manifest["domain"]) if manifest.get("domain") else ""
        absent = manifest.get("absent_files", [])
        known_files = {p.as_posix().lstrip("/") for p in owned_optional_files()}
        if not isinstance(absent, list) or any(p not in known_files for p in absent):
            raise Failure("Некорректный список отсутствующих файлов.")
        members = [m for m in members if m.name != "remnanode-backup-manifest.json"]
        for member in members:
            parts = PurePosixPath(member.name).parts
            if len(parts) >= 4 and parts[:2] == ("etc", "letsencrypt") and parts[2] in ("live", "archive", "renewal"):
                saved_domain = parts[3][:-5] if parts[2] == "renewal" else parts[3]
                if saved_domain != domain:
                    raise Failure("Домен сертификата не совпадает с описанием резервной копии.")
            dest = Path("/") / member.name
            if any(parent.is_symlink() for parent in dest.parents):
                raise Failure(f"Родительский каталог содержит небезопасный симлинк: {dest}")
        if any(p in {m.name for m in members} for p in absent):
            raise Failure("Противоречивое описание резервной копии.")
        confirm("Восстановление заменит настройки ноды/сайта и перезапустит ноду. DNS, firewall и панель не меняются. Продолжить?", acknowledged)
        snapshot = backup(data)
        with progress("Восстановление проверенных файлов из архива"):
            for relative in absent:
                dest = Path("/") / relative
                if any(parent.is_symlink() for parent in dest.parents) or (dest.exists() and not dest.is_file()):
                    raise Failure(f"Небезопасный существующий файл: {dest}")
                dest.unlink(missing_ok=True)
            for member in sorted(members, key=lambda m: (m.issym(), len(PurePosixPath(m.name).parts))):
                dest = Path("/") / member.name
                for parent in dest.parents:
                    if parent.is_symlink():
                        raise Failure(f"Родительский каталог содержит небезопасный симлинк: {parent}")
                if member.isdir():
                    dest.mkdir(parents=True, exist_ok=True)
                    os.chmod(dest, member.mode & 0o777 & ~0o022)
                elif member.issym():
                    if dest.is_dir() and not dest.is_symlink():
                        raise Failure(f"Нельзя заменить каталог симлинком: {dest}")
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    temporary = dest.with_name(dest.name + ".restore-new")
                    temporary.unlink(missing_ok=True)
                    temporary.symlink_to(member.linkname)
                    os.replace(temporary, dest)
                else:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with archive.extractfile(member) as incoming:
                        raw = incoming.read()
                    fd, name = tempfile.mkstemp(dir=dest.parent)
                    try:
                        with os.fdopen(fd, "wb") as out:
                            out.write(raw)
                            os.fchmod(out.fileno(), member.mode & 0o777 & ~0o022)
                        os.replace(name, dest)
                    finally:
                        if os.path.exists(name):
                            os.unlink(name)
        compose("config", "--quiet", label="Проверка восстановленного Compose")
        if NGINX.exists():
            run(["nginx", "-t"], "Проверка восстановленного nginx")
            run(["systemctl", "reload", "nginx"], "Перезагрузка восстановленного сайта")
        compose("up", "-d", label="Запуск восстановленной ноды")
        run(["systemctl", "daemon-reload"], "Перезагрузка восстановленных systemd-юнитов")
        restored = load_state()
        if restored["mode"] == "selfsteal":
            install_hook()
        else:
            run(["systemctl", "disable", "--now", "remnanode-cert-renew.timer"], check=False)
        say(f"Восстановление завершено. Копия предыдущего состояния: {snapshot}. Проверьте совместимость с настройками панели.", "OK")


def check(data, public=False):
    compose("config", "--quiet", label="Проверка синтаксиса Compose")
    _, _, name, service = read_compose()
    rc, output = run(["docker", "inspect", "-f", "{{.State.Running}}", service.get("container_name", "remnanode")], check=False)
    if rc or output.strip() != "true":
        raise Failure("Контейнер ноды не запущен.")
    say("Контейнер ноды запущен. Это ещё не подтверждает работоспособность клиентских соединений.", "OK")
    if data["mode"] == "selfsteal":
        with progress("Проверка срока действия сертификата"):
            if run(["openssl", "x509", "-in", CERTS / "fullchain.pem", "-noout", "-checkend", "604800"], check=False)[0]:
                raise Failure("Сертификат отсутствует, недоступен или истекает в течение 7 дней.")
        run(["nginx", "-t"], "Проверка синтаксиса nginx")
        if data["transport"] == "reality":
            url = f"https://{data['domain']}:{data['local_port']}/"
            options = ["--resolve", f"{data['domain']}:{data['local_port']}:127.0.0.1"]
        else:
            url = f"http://127.0.0.1:{data['local_port']}/"
            options = ["-H", "Host: " + data["domain"]]
        run(["curl", "--noproxy", "*", "--connect-timeout", "5", "--max-time", "15", "-fsS", "-o", "/dev/null", *options, url],
            "Проверка локального сайта-заглушки", timeout=20)
        if public:
            run(["curl", "--noproxy", "*", "--connect-timeout", "5", "--max-time", "20", "-fsS", "-o", "/dev/null", f"https://{data['domain']}/"],
                "Проверка HTTPS через публичный TCP/443 Xray", timeout=25)
            say("Публичный сайт отвечает. Это не проверка авторизованного VLESS-соединения.", "OK")
    elif public:
        raise Failure("Публичная проверка сайта доступна только в режиме с сайтом.")


def parser():
    # Argparse does not ship Russian translations on every server image.
    messages = {
        "usage: ": "использование: ", "positional arguments": "действия",
        "options": "параметры", "optional arguments": "параметры",
        "show this help message and exit": "показать справку и выйти",
        "show program's version number and exit": "показать версию и выйти",
        "the following arguments are required: %s": "нужны следующие аргументы: %s",
        "unrecognized arguments: %s": "неизвестные аргументы: %s",
        "invalid choice: %(value)r (choose from %(choices)s)": "недопустимое значение: %(value)r (варианты: %(choices)s)",
        "argument %(argument_name)s: %(message)s": "аргумент %(argument_name)s: %(message)s",
        "%(prog)s: error: %(message)s\n": "%(prog)s: ошибка: %(message)s\n",
        "expected one argument": "ожидается один аргумент",
    }
    argparse._ = lambda value: messages.get(value, value)
    p = argparse.ArgumentParser(prog="remnanode", description="Установка и управление Remnanode " + VERSION,
        epilog="Новая установка: remnanode install. Подключение управления к существующей ноде: bash install-remnanode.sh setup.")
    p.add_argument("--version", action="version", version=VERSION)
    commands = p.add_subparsers(dest="command", required=True)
    commands.add_parser("menu", help="Интерактивное управление нодой")
    commands.add_parser("migrate", help="Удаление компонентов старых версий (служебный пункт)")
    commands.add_parser("status")
    c = commands.add_parser("check"); c.add_argument("--public", action="store_true")
    c = commands.add_parser("logs"); c.add_argument("--site", action="store_true"); c.add_argument("--follow", "-f", action="store_true")
    commands.add_parser("restart")
    commands.add_parser("update")
    commands.add_parser("backup")
    c = commands.add_parser("restore"); c.add_argument("archive"); c.add_argument("--confirm-restore", action="store_true")
    commands.add_parser("adopt", help="Подключить управление без изменения firewall и Compose")
    c = commands.add_parser("bootstrap", help="Создать состояние установщика (служебный пункт)")
    c.add_argument("--panel-ip", required=True); c.add_argument("--node-port", type=int, required=True)
    c.add_argument("--ipv6", choices=["yes", "no"], default="no"); c.add_argument("--udp", choices=["yes", "no"], default="no")
    c = commands.add_parser("selfsteal"); subs = c.add_subparsers(dest="action", required=True)
    e = subs.add_parser("enable")
    e.add_argument("--panel-updated", action="store_true")
    e.add_argument("--domain"); e.add_argument("--email"); e.add_argument("--transport", choices=["reality", "tls"])
    e.add_argument("--acme", choices=("auto", "dns-01", "http-01"), default="http-01",
                   help="DNS-01 сохраняет отдельный токен Certbot для продления с правами 0600")
    e.add_argument("--local-port", type=int); e.add_argument("--ip")
    dns_mode = e.add_mutually_exclusive_group()
    dns_mode.add_argument("--cloudflare", action="store_true")
    dns_mode.add_argument("--manual-dns", action="store_true")
    e.add_argument("--replace-dns", action="store_true", help="Явно подтвердить замену существующей A-записи")
    e.add_argument("--ref"); e.add_argument("--site-subdir")
    d = subs.add_parser("disable"); d.add_argument("--panel-updated", action="store_true")
    c = commands.add_parser("site"); subs = c.add_subparsers(dest="action", required=True)
    s = subs.add_parser("update"); s.add_argument("--ref"); s.add_argument("--site-subdir")
    c = commands.add_parser("cert"); subs = c.add_subparsers(dest="action", required=True)
    s = subs.add_parser("renew"); s.add_argument("--dry-run", action="store_true")
    s = subs.add_parser("deploy", help=argparse.SUPPRESS); s.add_argument("--lineage", required=True)
    subs.add_parser("status")
    c = commands.add_parser("dns"); subs = c.add_subparsers(dest="action", required=True)
    s = subs.add_parser("ip"); s.add_argument("ip", nargs="?"); s.add_argument("--domain"); s.add_argument("--replace", action="store_true"); s.add_argument("--record-id")
    s = subs.add_parser("show"); s.add_argument("--domain")
    s = subs.add_parser("token"); s.add_argument("operation", choices=["set", "clear"])
    c = commands.add_parser("panel-ip"); c.add_argument("ip")
    return p


def dispatch(args, data):
    if args.command in ("adopt", "bootstrap", "migrate"):
        remove_legacy_scanner_rules()
    if args.command == "menu":
        interactive_menu()
    elif args.command == "migrate":
        return
    elif args.command == "adopt":
        read_compose()
        if STATE.exists():
            say("Существующие настройки управления сохранены.", "OK")
            return
        env_file = NODE / ".env"
        if env_file.exists():
            found = re.search(r"^NODE_PORT=['\"]?([0-9]+)['\"]?\s*$", env_file.read_text(), flags=re.M)
            if found:
                data["node_port"] = int(found[1])
        if not 1 <= int(data["node_port"]) <= 65535:
            raise Failure("Существующее значение NODE_PORT некорректно.")
        rc, status = run(["ufw", "status"], check=False)
        candidates = set(re.findall(rf"^{data['node_port']}/tcp\s+ALLOW\s+([0-9.]+)\s*(?:#.*)?$", status, flags=re.M))
        if len(candidates) == 1:
            data["panel_ip"] = ipv4(candidates.pop())
        else:
            raise Failure("Не удалось определить единственный разрешённый IP панели из UFW. Проверьте правила доступа к API.")
        _, ipv6_disabled = run(["sysctl", "-n", "net.ipv6.conf.all.disable_ipv6"], check=False)
        data["ipv6"] = ipv6_disabled.strip() == "0"
        data["udp"] = bool(re.search(r"^443/udp\s+ALLOW", status, flags=re.M))
        save_state(data)
        say("Управление подключено к существующей ноде. Compose, секреты, sysctl и firewall не изменены.", "OK")
    elif args.command == "bootstrap":
        if STATE.exists():
            raise Failure("Настройки управления уже существуют. Используйте меню вместо повторной установки.")
        data.update(panel_ip=ipv4(args.panel_ip), node_port=args.node_port, ipv6=args.ipv6 == "yes", udp=args.udp == "yes")
        save_state(data)
        say("Настройки управления созданы.", "OK")
    elif args.command == "status":
        say(f"Версия: {VERSION} | режим: {'обычный' if data['mode'] == 'plain' else 'с сайтом'} | транспорт: {data['transport']}")
        say(f"Домен: {data.get('domain') or 'не задан'} | панель: {data['panel_ip']} | API TCP/{data['node_port']}")
        say(f"IPv6: {'включён' if data['ipv6'] else 'выключен'} | UDP: {'включён' if data['udp'] else 'выключен'} | токен CF сохранён: {'да' if TOKEN.exists() else 'нет'}")
        rc, out = compose("ps", "--all", label="Чтение состояния ноды", check=False)
        print(out, end="")
        if rc:
            raise Failure("Не удалось прочитать состояние ноды.")
        if data["mode"] == "selfsteal":
            run(["systemctl", "is-active", "nginx", "remnanode-cert-renew.timer"], capture=False, check=False)
    elif args.command == "check":
        check(data, args.public)
    elif args.command == "logs":
        if args.site:
            run(["tail", "-n", "100", *( ["-f"] if args.follow else []), "/var/log/nginx/remnanode-error.log"], capture=False, timeout=None)
        else:
            compose("logs", "--tail", "100", *( ["-f"] if args.follow else []), capture=False, timeout=None)
    elif args.command in ("update", "restart"):
        backup(data)
        _, _, name, _ = read_compose()
        if args.command == "update":
            compose("pull", name, label="Загрузка образа ноды", timeout=900)
            compose("up", "-d", "--no-deps", name, label="Обновление контейнера ноды")
            say("Ссылка на образ в Compose сохранена. Если версия закреплена digest, перехода на другую версию не будет.")
        else:
            compose("restart", name, label="Перезапуск ноды")
        check(data)
    elif args.command == "backup":
        backup(data)
    elif args.command == "restore":
        restore(data, args.archive, args.confirm_restore)
    elif args.command == "selfsteal":
        if args.action == "enable":
            Path("/var/lib/remnanode-acme/.well-known/acme-challenge").mkdir(parents=True, exist_ok=True)
            enable(data, args)
        elif args.action == "disable":
            disable(data, args.panel_updated)
    elif args.command == "site":
        if not data.get("domain"):
            raise Failure("Сначала включите режим с сайтом.")
        backup(data)
        site_update(data, args.ref, args.site_subdir)
    elif args.command == "cert":
        if not data.get("domain"):
            raise Failure("Домен сертификата не задан.")
        if args.action == "deploy":
            cert_deploy(data, args.lineage)
        elif args.action == "status":
            run(["openssl", "x509", "-in", CERTS / "fullchain.pem", "-noout", "-subject", "-dates"], "Чтение срока действия сертификата", capture=False)
            run(["systemctl", "list-timers", "--all", "remnanode-cert-renew.timer"], capture=False)
        else:
            if data["mode"] != "selfsteal":
                raise Failure("В обычном режиме продление отключено. Сначала включите режим с сайтом.")
            # certbot's deploy hook calls this CLI; allow only that child to bypass the lock.
            env = dict(os.environ, REMNANODE_RENEW_CHILD="1")
            run(["certbot", "renew", "--cert-name", data["domain"], "--non-interactive", *( ["--dry-run"] if args.dry_run else [])],
                "Тестовое продление сертификата" if args.dry_run else "Продление сертификата при наступлении срока", timeout=480, env=env)
            if not args.dry_run:
                cert_deploy(data, str(LE / "live" / data["domain"]))
    elif args.command == "dns":
        if args.action == "token":
            if args.operation == "set":
                token = prompt("Токен Cloudflare API", secret=True)
                cf = Cloudflare(token)
                domain = hostname(data.get("domain") or prompt("Домен для проверки доступа токена"))
                with progress("Проверка доступа токена к DNS-зоне"):
                    zone = cf.zone(domain)
                    cf.records(zone["id"], domain)
                atomic_write(TOKEN, token + "\n")
                say("Токен сохранён в /etc/remnanode/cloudflare.token с правами 600 только для root.", "OK")
            else:
                TOKEN.unlink(missing_ok=True)
                say("Сохранённый токен удалён локально. При необходимости отзовите его в Cloudflare.", "OK")
            return
        domain = hostname(args.domain or data.get("domain") or prompt("Полное имя домена"))
        cf = cf_client()
        if args.action == "show":
            with progress("Чтение DNS-записей Cloudflare"):
                zone = cf.zone(domain)
                records = cf.records(zone["id"], domain)
            describe_records(records)
            if not records:
                say("Для указанного домена записей нет.")
        else:
            with progress("Определение нового IPv4 для DNS"):
                address = ipv4(args.ip, public=True) if args.ip else public_ip()
            dns_set(cf, domain, address, args.replace, args.record_id)
            if domain == data.get("domain"):
                data.update(dns_ip=address, cloudflare=True)
                save_state(data)
            say("Cloudflare принял изменение. Публичные DNS-серверы могут временно хранить старый адрес.")
    elif args.command == "panel-ip":
        address = ipv4(args.ip, public=True)
        previous = data["panel_ip"]
        if address == previous:
            say("IP панели не изменился.", "OK")
            return
        confirm(f"Разрешить API ноды TCP/{data['node_port']} от {address}, затем удалить доступ от {previous}?")
        backup(data)
        run(["ufw", "allow", "from", address, "to", "any", "port", str(data["node_port"]), "proto", "tcp", "comment", "Remnawave panel"],
            "Разрешение нового IP панели")
        run(["ufw", "--force", "delete", "allow", "from", previous, "to", "any", "port", str(data["node_port"]), "proto", "tcp"],
            "Удаление доступа от старого IP панели")
        data["panel_ip"] = address
        save_state(data)
        say("IP панели обновлён. Другие правила firewall не удалены.", "OK")


def menu_choice(title, items):
    print("\n" + "=" * 60)
    print("  " + title)
    print("=" * 60)
    for key, label in items:
        print(f"  {key:>2}. {label}")
    print("   0. Назад / выход")
    return prompt("Выберите пункт", "0")


def website_menu_args(data, transport):
    domain = hostname(prompt("Полное имя домена", data.get("domain", "")))
    email = prompt("Email для сертификата", data.get("email") or DEFAULT_EMAIL)
    args = ["selfsteal", "enable", "--domain", domain, "--email", email, "--transport", transport]
    automation = prompt("Настроить DNS через Cloudflare? да/нет", "да" if data.get("cloudflare") else "нет").lower()
    if automation in ("да", "д", "yes", "y"):
        args.append("--cloudflare")
        use_dns = prompt("DNS-01 с сохранением токена Certbot для продления? да/нет", "да").lower()
        if use_dns in ("да", "д", "yes", "y"):
            args.extend(["--acme", "dns-01"])
        if not os.environ.get("CF_API_TOKEN") and not TOKEN.exists():
            # Collect the credential together with settings, before starting work.
            token = prompt("Токен Cloudflare API", secret=True)
            Cloudflare(token)
            return args, token
    elif automation not in ("нет", "н", "no", "n"):
        raise Failure("Введите да или нет.")
    else:
        args.append("--manual-dns")
    return args, None


def interactive_menu():
    while True:
        data = load_state()
        selection = menu_choice(f"Remnanode {VERSION} | режим: {'обычный' if data['mode'] == 'plain' else 'с сайтом'} | {data.get('domain') or 'домен не задан'}", [
            ("1", "Состояние ноды"), ("2", "Проверить работоспособность"),
            ("3", "Журналы"), ("4", "Обновить / перезапустить ноду"),
            ("5", "Режим установки: обычный / сайт"), ("6", "Обновить сайт-заглушку"),
            ("7", "Сертификат и продление"), ("8", "DNS: посмотреть записи / изменить IP"),
            ("9", "Изменить IP панели в firewall"),
            ("10", "Резервные копии и восстановление"), ("11", "Токен Cloudflare")])
        if selection == "0":
            return
        operation, temporary_token = None, None
        try:
            if selection == "1":
                operation = ["status"]
            elif selection == "2":
                item = menu_choice("Проверка", [("1", "Локальная проверка"), ("2", "Локальная проверка + публичный HTTPS")])
                operation = ["check"] if item == "1" else ["check", "--public"] if item == "2" else None
            elif selection == "3":
                item = menu_choice("Журналы (Ctrl+C возвращает в меню)", [("1", "Последние сообщения ноды"), ("2", "Журнал ноды в реальном времени"), ("3", "Последние ошибки nginx"), ("4", "Ошибки nginx в реальном времени")])
                operation = {"1": ["logs"], "2": ["logs", "-f"], "3": ["logs", "--site"], "4": ["logs", "--site", "-f"]}.get(item)
            elif selection == "4":
                item = menu_choice("Управление контейнером", [("1", "Обновить ноду"), ("2", "Перезапустить ноду")])
                operation = {"1": ["update"], "2": ["restart"]}.get(item)
                if operation:
                    confirm("Возможен кратковременный разрыв подключений. Продолжить?")
            elif selection == "5":
                item = menu_choice("Режим установки", [("1", "Сайт для Reality / selfsteal"), ("2", "Сайт для VLESS TLS"), ("3", "Обычный режим без сайта")])
                if item in ("1", "2"):
                    operation, temporary_token = website_menu_args(data, "reality" if item == "1" else "tls")
                elif item == "3":
                    operation = ["selfsteal", "disable"]
            elif selection == "6":
                ref = prompt("Ветка, тег или commit сайта", data.get("site_ref", "HEAD"))
                subdir = prompt("Каталог готового сайта в репозитории", data.get("site_subdir", "."))
                operation = ["site", "update", "--ref", ref, "--site-subdir", subdir]
            elif selection == "7":
                item = menu_choice("Сертификат", [("1", "Состояние и срок действия"), ("2", "Продлить, если подошёл срок"), ("3", "Тестовое продление без замены сертификата")])
                operation = {"1": ["cert", "status"], "2": ["cert", "renew"], "3": ["cert", "renew", "--dry-run"]}.get(item)
            elif selection == "8":
                item = menu_choice("DNS Cloudflare", [("1", "Посмотреть записи домена"), ("2", "Изменить IP A-записи")])
                if item in ("1", "2"):
                    domain = hostname(prompt("Полное имя домена", data.get("domain", "")))
                    if item == "1":
                        operation = ["dns", "show", "--domain", domain]
                    else:
                        address = prompt("Новый публичный IPv4 (авто = IP этого сервера)", "авто")
                        operation = ["dns", "ip", "--domain", domain]
                        if address.lower() not in ("авто", "auto"):
                            operation.append(ipv4(address, public=True))
                        record_id = prompt("ID конкретной A-записи (Enter = автоматический выбор)")
                        if record_id:
                            operation.extend(["--record-id", record_id])
            elif selection == "9":
                operation = ["panel-ip", ipv4(prompt("Новый IPv4 панели", data["panel_ip"]), public=True)]
            elif selection == "10":
                item = menu_choice("Резервные копии", [("1", "Создать копию"), ("2", "Показать сохранённые копии"), ("3", "Восстановить из архива")])
                if item == "1":
                    operation = ["backup"]
                elif item == "2":
                    copies = sorted(BACKUPS.glob("remnanode-*.tar.gz"))
                    for path in copies:
                        print(f"   {path} ({path.stat().st_size // 1024} КБ)")
                    if not copies:
                        say("Резервных копий пока нет.")
                elif item == "3":
                    operation = ["restore", prompt("Полный путь к архиву")]
            elif selection == "11":
                item = menu_choice("Токен Cloudflare", [("1", "Задать / заменить сохранённый токен"), ("2", "Удалить локально сохранённый токен")])
                operation = {"1": ["dns", "token", "set"], "2": ["dns", "token", "clear"]}.get(item)
            else:
                say("Такого пункта нет.", "WARN")
            if operation:
                old_token = os.environ.get("CF_API_TOKEN")
                try:
                    if temporary_token:
                        os.environ["CF_API_TOKEN"] = temporary_token
                    main(operation)
                finally:
                    if temporary_token:
                        if old_token is None:
                            os.environ.pop("CF_API_TOKEN", None)
                        else:
                            os.environ["CF_API_TOKEN"] = old_token
        except (Failure, OSError, ValueError, tarfile.TarError) as error:
            say(str(error), "ERROR")
        except KeyboardInterrupt:
            say("Операция отменена. Возврат в меню.", "WARN")
        prompt("Нажмите Enter для возврата в меню")


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else argv
    args = parser().parse_args(arguments or ["menu"])
    if os.name != "posix" or os.geteuid() != 0:
        raise Failure("Запустите от root на ноде Debian/Ubuntu.")
    if args.command not in ("adopt", "bootstrap", "migrate") and not STATE.exists():
        raise Failure("Управление ещё не настроено. Выполните: bash install-remnanode.sh setup")
    import fcntl
    if args.command == "menu":
        # Do not keep the lock descriptor open while the menu recursively
        # dispatches actions. Each selected operation acquires its own lock.
        if not sys.stdin.isatty():
            raise Failure("Меню требует интерактивного терминала. Подключитесь по SSH без перенаправления ввода.")
        main(["migrate"])
        dispatch(args, load_state())
        return
    # Read-only commands and deploy hooks can run while renewal holds the lock.
    read_only = args.command in ("menu", "status", "check", "logs") or (args.command == "cert" and args.action == "status") or (args.command == "dns" and args.action == "show")
    renewal_child = args.command == "cert" and args.action == "deploy" and os.environ.get("REMNANODE_RENEW_CHILD") == "1"
    inherited = os.environ.get("NM_MANAGER_LOCK")
    with (os.fdopen(int(inherited), "a") if inherited else open("/run/remnanode-manager.lock", "w")) as lock:
        if not read_only and not renewal_child:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Failure("Другая операция управления уже выполняется. Дождитесь её завершения.") from None
        dispatch(args, load_state())


if __name__ == "__main__":
    try:
        main()
    except (Failure, OSError, ValueError, tarfile.TarError) as error:
        if os.environ.get("NM_TOKEN_STDIN") == "1":
            installation_step("error=" + failure_code)
        else:
            say(str(error), "ERROR")
        sys.exit(1)
    except KeyboardInterrupt:
        say("Отменено пользователем.", "WARN")
        sys.exit(130)
