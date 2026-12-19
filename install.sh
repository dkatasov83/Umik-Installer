#!/usr/bin/env bash
# UMIK bootstrap. This public file contains no device credentials.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
if [[ "$#" != 0 ]]; then
    echo "Usage: sudo bash install.sh"
    exit 2
fi
if [[ "$EUID" != 0 || ! -d /run/systemd/system ]]; then
    echo "Запустите sudo bash install.sh на Raspberry Pi OS 64-bit с systemd." >&2
    exit 1
fi
python3 -I -c 'import sys; sys.exit(0 if sys.version_info >= (3,11) else 1)' || {
    echo "Нужны Python 3.11+ и Raspberry Pi OS Bookworm или новее." >&2
    exit 1
}
exec 9>/run/lock/umik-update.lock
flock -n 9 || { echo "Дождитесь завершения установки или обновления." >&2; exit 1; }
if ! command -v git >/dev/null || ! command -v ssh-keygen >/dev/null || ! command -v ssh >/dev/null || [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y git openssh-client ca-certificates
fi
umask 077
python3 -I -B -u - <<'UMIK_BOOTSTRAP'
import json
import os
import re
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from http.client import HTTPSConnection, HTTPException
from pathlib import Path

HOST = "shum-adm.i20h.ru"
ORIGIN = "https://" + HOST
CONFIG = Path("/etc/umik")
ACCESS = CONFIG / "git"
KEY = ACCESS / "id_ed25519"
PINS = ACCESS / "known_hosts"
PROFILE = CONFIG / "customer-backend.json"
INVITATION = ACCESS / "pending-portal.json"
PENDING = ACCESS / "install-request"
# GitHub's public Ed25519 host key from https://api.github.com/meta
GITHUB_HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
REMOTES = ("git@github.com:dkatasov83/Umik.git", "ssh://git@ssh.github.com:443/dkatasov83/Umik.git")
BRANCH = "main"


def stop(message):
    raise SystemExit("UMIK: " + message)


def read_serial():
    for path in (Path("/proc/device-tree/serial-number"), Path("/proc/cpuinfo")):
        try:
            text = path.read_text(encoding="ascii")
        except (OSError, UnicodeError):
            continue
        if path.name == "cpuinfo":
            text = next((line.partition(":")[2] for line in text.splitlines()
                         if line.partition(":")[0].strip() == "Serial"), "")
        value = text.strip("\x00 \t\r\n").lower()
        if re.fullmatch("[0-9a-f]{16}", value) and value.strip("0"):
            return value
    stop("Заводской номер Raspberry Pi не найден.")


def check_path(path, directory=False):
    info = path.lstat()
    safe = stat.S_ISDIR if directory else stat.S_ISREG
    if (not safe(info.st_mode) or info.st_uid != 0
            or info.st_mode & (0o022 if path == CONFIG else 0o077)):
        stop(f"Проверьте владельца и права {path}.")


def exists(path):
    if not os.path.lexists(path):
        return False
    check_path(path)
    return True


def create_file(path, content):
    # Publish a complete file on the same filesystem. Never overwrite existing credentials.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        name = Path(handle.name)
        try:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            os.link(name, path)
        finally:
            name.unlink(missing_ok=True)


def api(path, data, token=None):
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if token is not None:
        headers["Authorization"] = "Device " + token
    conn = HTTPSConnection(HOST, timeout=20, context=ssl.create_default_context())
    try:
        conn.request("POST", path, body=json.dumps(data).encode(), headers=headers)
        resp = conn.getresponse()
        if resp.status != 200:
            return resp.status, None
        raw = resp.read(65537)
        if len(raw) > 65536:
            stop("Слишком большой ответ сервера.")
        result = json.loads(raw)
        if not isinstance(result, dict):
            stop("Неверный формат ответа сервера.")
        return 200, result
    finally:
        conn.close()


def token_for(serial):
    first = not exists(PROFILE)
    if first:
        status, profile = api("/api/v1/devices/provision/", {"serial_num": serial})
        if status == 404:
            stop("Внесите заводской номер платы в базу и повторите установку.")
        if status == 409:
            stop("Токен уже выдавался. Восстановите профиль этой платы или обратитесь к администратору.")
        if status != 200:
            stop(f"Регистрация не подтверждена, HTTP {status}.")
    else:
        profile = json.loads(PROFILE.read_bytes())
    if not isinstance(profile, dict):
        stop("Некорректный профиль мониторинга.")
    token = profile.get("token")
    url = profile.get("server_url")
    if (not isinstance(token, str) or not re.fullmatch(r"[!-~]+", token)
            or type(profile.get("device_id")) not in (int, str) or not str(profile["device_id"]).strip()
            or not isinstance(url, str) or not re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]+)?/?", url)):
        stop("Неверные поля конфигурации. Проверьте выдачу токена в панели.")
    if first:
        create_file(PROFILE, json.dumps(profile).encode())
    if url.rstrip("/") != ORIGIN:
        stop("Для этого прибора назначен другой сервер. Профиль сохранён, токен никуда не отправлен.")
    return token


def git_env():
    # Do not allow system SSH agents to offer other keys.
    return dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_SSH_COMMAND=(
        f"ssh -F /dev/null -i {KEY} -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes "
        f"-o StrictHostKeyChecking=yes -o UserKnownHostsFile={PINS} -o GlobalKnownHostsFile=/dev/null "
        "-o HostKeyAlgorithms=ssh-ed25519 -o ConnectTimeout=8 -o ServerAliveInterval=10 -o ServerAliveCountMax=3"))


def accessible():
    for remote in REMOTES:
        try:
            check = subprocess.run(["git", "ls-remote", "--exit-code", remote, "refs/heads/" + BRANCH],
                                   capture_output=True, env=git_env(), timeout=18)
        except subprocess.TimeoutExpired:
            continue
        if not check.returncode and re.fullmatch(rb"[0-9a-f]{40}\s+refs/heads/main\s*", check.stdout):
            return remote, check.stdout.split()[0].decode()
    return None


def approve(serial, public):
    token = token_for(serial)
    status, result = api("/api/v1/devices/install/", {"serial_num": serial, "public_key": public}, token)
    if status in (404, 405):
        print("Автовыдача ключа недоступна. Попросите владельца проекта один раз добавить открытый ключ.")
        print("https://github.com/dkatasov83/Umik/settings/keys → Add deploy key")
        print("Title: umik-" + serial + "   |   Allow write access оставить выключенным")
        print(public)
        print("Ожидаю подтверждение до 10 минут. После добавления продолжу автоматически.")
        deadline = time.monotonic() + 600
    else:
        if status != 200 or result.get("ok") is not True or result.get("read_only") is not True:
            stop(f"Доступ к проекту не подтверждён, HTTP {status}. Обратитесь к администратору.")
        invitation = result.get("portal_profile")
        if invitation is not None:
            if not isinstance(invitation, dict):
                stop("Неверный формат приглашения.")
            provision = invitation.get("provision", {"server_url": ORIGIN, "serial_num": serial})
            if (invitation.get("version") != 2
                    or invitation.get("device_id") != "UMIK-" + serial
                    or not isinstance(provision, dict)
                    or provision.get("server_url", "").rstrip("/") != ORIGIN
                    or provision.get("serial_num") not in ("", serial)):
                stop("Приглашение портала не соответствует плате.")
            invitation["provision"] = {"server_url": ORIGIN, "serial_num": serial}
            if exists(INVITATION):
                if json.loads(INVITATION.read_bytes()) != invitation:
                    stop("Уже сохранено другое приглашение.")
            else:
                create_file(INVITATION, json.dumps(invitation).encode())
        deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        head = accessible()
        if head:
            return head
        time.sleep(8)
    stop("Нет доступа к GitHub. Проверьте ключ и сеть, затем повторите sudo bash install.sh.")


def download(work, remote, expected):
    # Materialize only device-side files.
    git = ["git", "-C", str(work)]
    def run(args, **kwargs):
        return subprocess.run(args, env=git_env(), check=True, timeout=360, **kwargs)
    run(["git", "clone", "--filter=blob:none", "--depth=1", "--single-branch", "--branch", BRANCH,
         "--no-tags", "--no-checkout", "--", remote, str(work)])
    if run(git + ["rev-parse", "HEAD"], stdout=subprocess.PIPE).stdout.strip().decode() != expected:
        stop("Версия изменилась во время загрузки. Повторите запуск.")
    excluded = ["server_monitoring", "tests/portal_server", "deploy/configure_vps_tunnel.sh",
                "deploy/test_local.ps1", "deploy/test_local.sh", "requirements-dev.txt",
                "docs/BACKEND_PORTAL_INTEGRATION_RU.md"]
    rules = ["/Project_Umik/*"] + ["!/Project_Umik/" + item for item in excluded]
    run(git + ["sparse-checkout", "set", "--no-cone", "--stdin"], input=("\n".join(rules)+"\n").encode())
    run(git + ["checkout", "--detach", "HEAD"])
    source = work / "Project_Umik"
    if any(os.path.lexists(source / item) for item in excluded):
        stop("Неверный состав пакета.")
    return source


def main():
    serial = read_serial()
    print("1/3  Raspberry Pi", serial)
    for path, mode in ((CONFIG, 0o755), (ACCESS, 0o700)):
        path.mkdir(mode=mode, exist_ok=True)
        check_path(path, True)
    if not exists(PINS):
        create_file(PINS, ("github.com,[ssh.github.com]:443 " + GITHUB_HOST_KEY + "\n").encode())
    new_key = not exists(KEY)
    if new_key:
        if os.path.lexists(str(KEY)+".pub"):
            stop("Обнаружена неполная пара ключей Git. Проверьте /etc/umik/git.")
        if not exists(PENDING):
            create_file(PENDING, serial.encode())
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "UMIK", "-f", str(KEY)],
                       check=True, stdin=subprocess.DEVNULL)
    if exists(PENDING):
        if PENDING.read_bytes() != serial.encode():
            stop("Незавершённая регистрация принадлежит другой плате.")
        public = subprocess.check_output(["ssh-keygen", "-y", "-P", "", "-f", str(KEY)], text=True)
        public = " ".join(public.split()[:2])
        if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", public):
            stop("Для доступа к проекту требуется открытый ключ Ed25519.")
        head = approve(serial, public)
        PENDING.unlink()
    else:
        head = accessible()
        if not head:
            stop("Не удалось использовать уже установленный ключ. Проверьте сеть и доступ к проекту.")
    remote, commit = head
    print("2/3  Загружаю версию", commit[:12])
    with tempfile.TemporaryDirectory(prefix="umik-install-") as temp:
        source = download(Path(temp)/"src", remote, commit)
        options = ["--backend-url", ORIGIN]
        invited = exists(INVITATION)
        if invited:
            options = ["--portal-config", str(INVITATION)]
        print("3/3  Настраиваю службы и проверяю ответы сервера")
        rc = subprocess.run(["python3", str(source/"deploy/easy_setup.py"), "--source", str(source),
                             "--repository", remote, "--branch", BRANCH, *options]).returncode
        if rc == 0 and invited:
            INVITATION.unlink()
        raise SystemExit(rc)


try:
    main()
except KeyboardInterrupt:
    stop("Установка прервана. При повторном запуске профиль будет сохранён.")
except (OSError, ValueError, AttributeError, TypeError, subprocess.SubprocessError, HTTPException) as exc:
    stop(f"Установка прервана ({type(exc).__name__}). Проверьте сеть и конфигурацию. Секреты в журнал не выводятся.")
UMIK_BOOTSTRAP
