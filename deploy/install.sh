#!/usr/bin/env bash
set +x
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
root=/opt/nodemonitor
binary=$PWD/agent
if systemctl is-active --quiet nodemonitor-application.service || systemctl is-active --quiet nodemonitor-update.service; then
  echo 'Сервер занят. Дождитесь окончания задания.' >&2; exit 1
fi
if [[ ${2:-} == --enable-updates && ! -s release.pub ]]; then
  echo 'В комплекте нет ключа обновлений. Обновите панель.' >&2
  exit 1
fi
if [[ ${2:-} == --upgrade-apps || ${2:-} == --enable-updates ]]; then
  node=${3:?}
  [[ $node =~ ^[0-9a-f-]{36}$ && -f $root/credentials.json && -f application.pub ]] || exit 1
  (cd "$root"; "$binary" matches "$endpoint" <<<"$node.upgrade")
fi
if [[ ${2:-} == --remove ]]; then
  node=${3:?Укажите ID сервера}
  [[ $node =~ ^[0-9a-f-]{36}$ && ! -L $root && -f $root/credentials.json ]] || exit 1
  cd "$root"
  "$binary" matches "$endpoint" <<<"$node.remove"
  for dir in bin backups updates data data/queue /run/nodemonitor; do
    [[ ! -L $dir ]] || { echo "Обнаружена ссылка $dir" >&2; exit 1; }
  done
  for unit in nodemonitor-helper.service nodemonitor-update.service; do
    grep -q '^ExecStart=/opt/nodemonitor/' "/etc/systemd/system/$unit" || exit 1
  done
  if systemctl is-active --quiet nodemonitor-update.service; then
    echo 'Дождитесь окончания обновления.' >&2; exit 1
  fi
  docker compose -f docker-compose.yml stop agent
  docker compose -f docker-compose.yml rm -f agent
  docker compose -f docker-compose.yml down
  systemctl disable --now nodemonitor-helper.service nodemonitor-update.service
  if grep -qs '^ExecStart=/opt/nodemonitor/bin/nodemonitor-helper application-run' /etc/systemd/system/nodemonitor-application.service; then
    systemctl disable nodemonitor-application.service
    rm -f /etc/systemd/system/nodemonitor-application.service
  fi
  if [[ -d updates/application && ! -L updates/application ]]; then
    rm -f updates/application/{ack,pending,manifest,manager,report,site.steps} updates/application/????????-????-????-????-????????????
    rmdir updates/application || true
  fi
  rm -f application.pub /etc/systemd/system/nodemonitor-{helper,update}.service /run/nodemonitor/helper.sock
  systemctl daemon-reload
  while read -r tag; do
    if [[ $tag =~ ^nodemonitor-agent:[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      docker image rm "$tag" || echo "Образ $tag занят"
    fi
  done < <(docker image ls --format '{{.Repository}}:{{.Tag}}' nodemonitor-agent)
  rm -f credentials.json credentials.tmp node.json ca.crt release.pub docker-compose.yml \
    bin/nodemonitor-helper bin/helper.new backups/{helper,guard,compose.yml} \
    backups/docker-compose-[0-9]*.yml updates/current.json data/queue/{loss,.pending}
  find updates -maxdepth 1 -regextype posix-extended -type f -regex 'updates/[0-9a-f-]{36}\.(ack|json)' -delete
  find data/queue -maxdepth 1 -regextype posix-extended -type f -regex 'data/queue/[0-9]{20}\.pkt' -delete
  rmdir bin backups updates data/queue data /run/nodemonitor 2>/dev/null || true
  cd /
  rmdir "$root" || echo 'В каталоге остались дополнительные файлы. Проверьте их вручную.'
  echo 'Agent и Helper удалены. Отзовите доступ в панели.'
  exit 0
fi
if [[ ${2:-} == --rotate ]]; then
  [[ -s $root/credentials.json && -f $root/node.json ]] || { echo 'Сначала установите Agent.' >&2; exit 1; }
  if [[ -t 0 ]]; then read -rsp 'Одноразовый токен: ' token; echo; else IFS= read -rs token; fi
  [[ $token =~ ^[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}$ ]] || exit 1
  cd "$root"
  "$binary" matches "$endpoint" <<<"$token"
  docker compose config --quiet
  "$binary" enroll "$endpoint" <<<"$token"
  unset token
  chown 65532:65532 credentials.json
  chmod 0400 credentials.json
  docker compose up -d --force-recreate --pull never agent
  echo 'Новый ключ сохранён. Проверьте подключение в панели.'
  exit 0
fi
if [[ ${2:-} == --stdin ]]; then
  IFS= read -rs token
  [[ $token =~ ^[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}$ ]] || { echo 'Некорректный токен.' >&2; exit 1; }
  if [[ -s $root/credentials.json ]]; then
    (cd "$root"; "$binary" matches "$endpoint" <<<"$token") || {
      echo 'Нода уже привязана к другой записи. Установка остановлена.' >&2; exit 1
    }
    unset token
    if [[ -f $root/docker-compose.yml && -x $root/bin/nodemonitor-helper && -f $root/node.json ]]; then
      systemctl start docker nodemonitor-helper.service
      (cd "$root"; docker compose up -d --pull never agent)
      echo 'Используется существующая регистрация.'
      exit 0
    fi
  fi
fi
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
install -d -m 0700 "$root" "$root/bin" "$root/data" "$root/backups" "$root/updates"
if [[ -f application.pub ]]; then
  [[ $(stat -c %s application.pub) == 32 ]] || exit 1
  if [[ -e $root/application.pub ]]; then
    cmp -s application.pub "$root/application.pub" || { echo 'Другой ключ приложений.' >&2; exit 1; }
  else
    install -m 0600 application.pub "$root/application.pub"
  fi
fi
if [[ -f release.pub ]]; then
  [[ $(stat -c %s release.pub) == 32 ]] || exit 1
  if [[ -f $root/release.pub ]]; then
    cmp -s release.pub "$root/release.pub" || { echo 'Другой ключ подписи.' >&2; exit 1; }
  else
    install -m 0600 release.pub "$root/release.pub"
  fi
fi
if [[ -f $root/docker-compose.yml ]] && ! cmp -s docker-compose.yml "$root/docker-compose.yml"; then
  # Migrate only known stock templates. Preserve local overrides.
  case $(sha256sum "$root/docker-compose.yml" | cut -d' ' -f1) in
    bd7fae42695ea489259e99a859822e599ee2d0ac12988a8b3f4f60b8849545c6) old=0.1.0 ;;
    aa2c1e0f78cabd3e4b418d8dcd777dc597c6ecdc928cb686346e5ccad3ceebe3) old=0.2.0 ;;
    *)
      old=$(sed -nE 's/^    image: nodemonitor-agent:([0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5})$/\1/p' "$root/docker-compose.yml")
      if [[ -z $old ]] || ! cmp -s <(sed "s/nodemonitor-agent:0.5.1/nodemonitor-agent:$old/" docker-compose.yml) "$root/docker-compose.yml"; then
        echo 'Локальный docker-compose.yml изменён. Сверьте его с шаблоном комплекта перед обновлением.' >&2; exit 1
      fi ;;
  esac
  install -m 0600 "$root/docker-compose.yml" "$root/backups/docker-compose-$old.yml"
fi
docker build --network=none -t nodemonitor-agent:0.5.1 .
install -d -o 65532 -g 65532 -m 0700 "$root/data/queue"
if [[ ! -e $root/ca.crt ]]; then
  if [[ -s ca.crt ]]; then
    install -m 0644 ca.crt "$root/"
  else
    install -m 0644 /etc/ssl/certs/ca-certificates.crt "$root/ca.crt"
  fi
fi
if [[ ! -s $root/credentials.json ]]; then
  if [[ -z ${token:-} ]]; then
    read -rsp 'Одноразовый токен: ' token
    echo
  fi
  (cd "$root"; "$binary" enroll "$endpoint" <<<"$token") || {
    echo 'Не удалось зарегистрировать ноду. Проверьте адрес, TLS и срок действия токена.' >&2; exit 1
  }
  unset token
fi
chown 65532:65532 "$root/credentials.json"
chmod 0400 "$root/credentials.json"
install -m 0600 docker-compose.yml "$root/"
install -m 0755 helper "$root/bin/helper.new"
mv -f "$root/bin/helper.new" "$root/bin/nodemonitor-helper"
install -m 0700 helper "$root/backups/guard"
install -m 0644 nodemonitor-application.service nodemonitor-update.service /etc/systemd/system/
install -m 0644 nodemonitor-helper.service /etc/systemd/system/nodemonitor-helper.service
"$root/bin/nodemonitor-helper" configure
systemctl daemon-reload
systemctl enable nodemonitor-application.service nodemonitor-helper.service nodemonitor-update.service
systemctl restart nodemonitor-helper.service
systemctl is-active --quiet nodemonitor-helper.service
echo 'Helper запущен.'
cd "$root"
docker compose up -d --force-recreate agent
echo 'Agent 0.5.1 запущен. Проверьте первый сигнал в панели.'
