#!/usr/bin/env bash
# UMIK bootstrap. Keep personalized copies private until activation expires.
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
import secrets
import ssl
import stat
import subprocess
import tempfile
import time
from http.client import HTTPSConnection, HTTPException
from pathlib import Path

HOST = "shum-adm.i20h.ru"
ORIGIN = "https://" + HOST
PROVISION = "/api/v1/devices/provision/"
# Replaced only in a private, time-limited download from the device dashboard.
ACTIVATION = None
CONFIG = Path("/etc/umik")
ACCESS = CONFIG / "git"
KEY = ACCESS / "id_ed25519"
PINS = ACCESS / "known_hosts"
PROFILE = CONFIG / "customer-backend.json"
INVITATION = ACCESS / "pending-portal.json"
PENDING = ACCESS / "install-request"
REQUEST_ID = ACCESS / "provision-id"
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


def registration_error(status, result):
    error = result.get("error") if isinstance(result, dict) else None
    code = error.get("code") if isinstance(error, dict) else None
    messages = {
        "unknown_device": "Внесите заводской номер платы в базу и повторите установку.",
        "unknown_serial": "Внесите заводской номер платы в базу и повторите установку.",
        "ambiguous_serial": "В базе несколько приборов с этим номером. Обратитесь к администратору.",
        "already_provisioned": "Токен уже выдавался. Восстановите профиль этой платы или обратитесь к администратору.",
        "not_configured": "Сервер не настроен для выдачи конфигурации. Обратитесь к администратору.",
        "missing_field": "Сервер не получил обязательное поле. Проверьте серийный номер.",
        "activation_denied": "Разрешение недействительно или истекло. Проверьте карточку прибора.",
        "binding_conflict": "Устройство уже связано с другой установкой. Обратитесь к администратору.",
        "provision_unavailable": "Выдача доступа временно недоступна. Запустите тот же файл ещё раз.",
        "invalid_request": "Сервер отклонил формат запроса. Проверьте версию загрузчика.",
    }
    if isinstance(code, str) and code in messages:
        print(json.dumps({"error": {"code": code}}))
        stop(messages[code])
    stop(f"Регистрация не подтверждена, HTTP {status}. Проверьте ответ в журнале сервера.")


def public_key():
    public = subprocess.check_output(["ssh-keygen", "-y", "-P", "", "-f", str(KEY)], text=True)
    public = " ".join(public.split()[:2])
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", public):
        stop("Для доступа к проекту требуется открытый ключ Ed25519.")
    return public


def request_profile(serial):
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    data = {"serial_num": serial}
    if ACTIVATION is not None:
        if not exists(REQUEST_ID):
            create_file(REQUEST_ID, secrets.token_urlsafe(32).encode("ascii"))
        request_id = REQUEST_ID.read_text(encoding="ascii")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", request_id):
            stop("Повреждён идентификатор регистрации. Обратитесь к администратору.")
        headers["Idempotency-Key"] = request_id
        data.update(public_key=public_key(), activation_token=ACTIVATION["activation_token"])
    elif exists(REQUEST_ID):
        stop("Начата персональная установка. Запустите тот же файл из карточки прибора.")
    conn = HTTPSConnection(HOST, timeout=20, context=ssl.create_default_context())
    try:
        conn.request("POST", PROVISION, body=json.dumps(data).encode(), headers=headers)
        resp = conn.getresponse()
        print(f"POST {PROVISION} → HTTP {resp.status}")
        raw = resp.read(65537)
        if len(raw) > 65536:
            stop("Слишком большой ответ сервера.")
        if not raw.strip():
            stop("Сервер вернул пустой ответ.")
        try:
            result = json.loads(raw)
        except (ValueError, RecursionError):
            stop("Сервер вернул ответ без корректного JSON.")
        if resp.status != 200:
            registration_error(resp.status, result)
        if not isinstance(result, dict):
            stop("Неверный формат ответа сервера.")
        if ACTIVATION is not None:
            access = result.pop("git_access", None)
            if not isinstance(access, dict) or access.get("read_only") is not True:
                stop("Сервер не подтвердил доступ к проекту только для чтения. Проверьте настройку бэка.")
            print("Сервер подтвердил доступ к проекту только для чтения.")
            # Keep only the monitoring credentials, never a copy of the activation.
            return {name: result.get(name) for name in ("server_url", "device_id", "token")}
        return result
    finally:
        conn.close()


def ensure_profile(serial):
    first = not exists(PROFILE)
    if not first:
        profile = json.loads(PROFILE.read_bytes())
    else:
        try:
            profile = request_profile(serial)
        except (HTTPException, TimeoutError, ConnectionError):
            if ACTIVATION is None:
                raise
            print("Связь прервалась. Повторяю запрос с тем же идентификатором…")
            time.sleep(2)
            profile = request_profile(serial)
    if not isinstance(profile, dict):
        stop("Некорректный профиль мониторинга.")
    token = profile.get("token")
    url = profile.get("server_url")
    if (not isinstance(token, str) or not re.fullmatch(r"[!-~]+", token)
            or type(profile.get("device_id")) not in (int, str) or not str(profile["device_id"]).strip()
            or not isinstance(url, str) or not re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]+)?/?", url)):
        stop("Неверные поля конфигурации. Проверьте выдачу токена в панели.")
    if ACTIVATION is not None and str(profile["device_id"]) != ACTIVATION["device_id"]:
        stop("Профиль не соответствует карточке прибора. Проверьте плату и SD-карту.")
    if first:
        create_file(PROFILE, json.dumps(profile).encode())
        print("Ответ сервера сохранён на Raspberry Pi.")
    else:
        print("Конфигурация с Raspberry Pi. Повторный запрос не выполнялся.")
    # Only expose these fields. Never dump arbitrary server data or a saved secret.
    print(json.dumps({"server_url": url, "device_id": profile["device_id"], "token": "***"}, indent=2))
    if exists(REQUEST_ID):
        REQUEST_ID.unlink()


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


def wait_for_github(serial, public):
    print("Попросите владельца проекта один раз добавить открытый ключ этой платы в GitHub.")
    print("https://github.com/dkatasov83/Umik/settings/keys → Add deploy key")
    print("Title: umik-" + serial + "   |   Allow write access оставить выключенным")
    print(public)
    print("Ожидаю подтверждение до 10 минут. После добавления продолжу автоматически.")
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        head = accessible()
        if head:
            return head
        time.sleep(8)
    stop("Нет доступа к GitHub. Проверьте ключ и сеть, затем повторите sudo bash install.sh.")


def automatic_access():
    print("Проверяю подключение к проекту…")
    for delay in (0, 2, 5):
        time.sleep(delay)
        head = accessible()
        if head:
            return head
    stop("Не удалось скачать проект. Проверьте сеть и привязку ключа в GitHub. Профиль сохранён.")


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
    if ACTIVATION is not None:
        if (not isinstance(ACTIVATION, dict) or ACTIVATION.get("serial_num") != serial
                or not isinstance(ACTIVATION.get("device_id"), str)
                or not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", ACTIVATION["device_id"])
                or not isinstance(ACTIVATION.get("activation_token"), str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{43}", ACTIVATION["activation_token"])):
            stop("Проверьте персональный файл и заводской номер Raspberry Pi.")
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
    pending = exists(PENDING)
    if pending and PENDING.read_bytes() != serial.encode():
        stop("Незавершённая регистрация принадлежит другой плате.")
    if pending or ACTIVATION is not None or exists(PROFILE):
        ensure_profile(serial)
    if ACTIVATION is not None:
        head = automatic_access()
    elif pending:
        head = None if new_key else accessible()
        if not head:
            head = wait_for_github(serial, public_key())
    else:
        head = accessible()
        if not head:
            stop("Не удалось использовать уже установленный ключ. Проверьте сеть и доступ к проекту.")
    if pending:
        PENDING.unlink()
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
