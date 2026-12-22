#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $EUID == 0 && -d /run/systemd/system ]] || { echo 'Требуется root и systemd.' >&2; exit 1; }
endpoint=${1:?Укажите адрес gRPC в формате host:port}
cd "$(dirname "$0")"
source /etc/os-release
[[ $ID == debian || $ID == ubuntu ]] || { echo 'Требуется Debian или Ubuntu.' >&2; exit 1; }
case $(uname -m) in x86_64|aarch64) ;; *) echo 'Архитектура не поддерживается.' >&2; exit 1;; esac
sha256sum --check SHA256SUMS
exec 9>/run/nodemonitor-install.lock
flock -n 9 || exit 1
if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
  apt-get update -qq
  packages=()
  if ! command -v docker >/dev/null; then
    packages+=(docker.io)
    if apt-cache show docker-cli 2>/dev/null | grep '^Package: docker-cli$' >/dev/null; then
      packages+=(docker-cli)
    fi
  fi
  if [[ $ID == ubuntu ]]; then
    packages+=(docker-compose-v2)
  elif apt-cache show docker-compose 2>/dev/null | grep '^Version: 2\.' >/dev/null; then
    packages+=(docker-compose)
  else
    echo 'Установите Docker Compose v2 из репозитория Docker.' >&2; exit 1
  fi
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${packages[@]}" </dev/null
fi
systemctl start docker
docker compose version
docker build --network=none -t nodemonitor-agent:0.2.0 .
root=/opt/nodemonitor
install -d -m 0700 "$root" "$root/bin" "$root/data" "$root/backups"
if [[ -f $root/docker-compose.yml ]] && ! cmp -s docker-compose.yml "$root/docker-compose.yml"; then
  # Only migrate the unmodified 0.1.0 template. Preserve local overrides.
  if [[ $(sha256sum "$root/docker-compose.yml" | cut -d' ' -f1) != bd7fae42695ea489259e99a859822e599ee2d0ac12988a8b3f4f60b8849545c6 ]]; then
    echo 'Локальный docker-compose.yml изменён. Сверьте его с шаблоном комплекта перед обновлением.' >&2
    exit 1
  fi
  install -m 0600 "$root/docker-compose.yml" "$root/backups/docker-compose-0.1.0.yml"
fi
install -m 0600 docker-compose.yml "$root/"
install -m 0755 helper "$root/bin/nodemonitor-helper"
install -m 0644 nodemonitor-helper.service /etc/systemd/system/nodemonitor-helper.service
if [[ ! -e $root/ca.crt ]]; then
  if [[ -s ca.crt ]]; then
    install -m 0644 ca.crt "$root/"
  else
    install -m 0644 /etc/ssl/certs/ca-certificates.crt "$root/ca.crt"
  fi
fi
systemctl daemon-reload
systemctl enable nodemonitor-helper.service
systemctl restart nodemonitor-helper.service
systemctl is-active --quiet nodemonitor-helper.service
echo 'Helper запущен.'
if [[ ! -s $root/credentials.json ]]; then
  read -rsp 'Одноразовый токен: ' token
  echo
  binary=$PWD/agent
  (cd "$root"; printf '%s\n' "$token" | "$binary" enroll "$endpoint")
  unset token
fi
chown 65532:65532 "$root/credentials.json"
chmod 0400 "$root/credentials.json"
cd "$root"
docker compose up -d --force-recreate agent
echo 'Agent 0.2.0 запущен. Проверьте первый сигнал в панели.'
