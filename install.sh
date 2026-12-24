#!/usr/bin/env bash
# UMIK bootstrap. Keep personalized copies private until activation expires.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

cancel() {
    echo 'Отменено. Ничего не изменено.'
    exit 0
}

case "$#" in
    0)
        if [[ -t 0 ]]; then
            printf '%s\n' 'UMIK · Raspberry Pi' '[I] Установить или продолжить установку' '[U] Удалить'
            printf 'Введите I или U и нажмите Enter. Любой другой ввод отменит действие. '
            IFS= read -r action || cancel
        else
            # Preserve unattended installations that run without a terminal.
            action=I
        fi
        ;;
    1) action=$1 ;;
    *) echo 'Использование: sudo bash install.sh [I|U]' >&2; exit 2 ;;
esac

case "$action" in
    [Ii]) set -- ;;
    [Uu])
        printf '%s\n' 'Удаление отключит портал и его туннели. Используйте терминал платы или Raspberry Pi Connect.' \
            '[1] Удалить приложение, сохранить настройки, записи и токен для переустановки' \
            '[2] Удалить приложение и все его локальные данные. Потребуется подтверждение DELETE.'
        printf 'Введите 1 или 2 и нажмите Enter. Любой другой ввод отменит удаление. '
        IFS= read -r mode || cancel
        case "$mode" in
            1) set -- --remove ;;
            2) set -- --purge ;;
            *) cancel ;;
        esac
# BEGIN UMIK UNINSTALL
#!/usr/bin/env bash
# Removes the standard UMIK-Auto deployment only. No arguments = preview.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
exec python3 -IBu - "$@" <<'UMIK_UNINSTALL'
import argparse
import fcntl
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path("/")
SYSTEM = ROOT / "etc/systemd/system"
PANEL = SYSTEM / "umik-panel.service.d"
BASE = ("agent", "measurement", "analyzer", "panel", "charts", "tunnel", "tunnel-backup", "update-recovery")
UNITS = ["umik-" + name + ".service" for name in BASE]
PORTAL = "umik-portal-link.service"
TEST = "umik-customer-fault-test@"
LOCKS = ("run/lock/umik-update.lock", "run/umik-portal-link-install.lock")


def run(*args, allow=(0,)):
    result = subprocess.run(args, capture_output=True, text=True, errors="replace",
                            env={**os.environ, "LC_ALL": "C", "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": ""},
                            timeout=150)
    if result.returncode not in allow:
        raise RuntimeError(f"Не удалось выполнить {' '.join(args)}. Код {result.returncode}.")
    return result


def entries(parent, pattern):
    if parent.is_dir() and not parent.is_symlink():
        return sorted(p for p in parent.iterdir() if re.fullmatch(pattern, p.name))
    return []


def inventory():
    loaded, installed = set(), set()
    # Some systemd versions return 1 for a glob with no matches. Filter locally
    # so an empty installation is valid and a real systemctl failure still aborts.
    for action, target, flags in (("list-units", loaded, ("--all", "--plain")), ("list-unit-files", installed, ())):
        table = run("systemctl", action, *flags, "--no-pager", "--no-legend").stdout
        target.update(line.split()[0] for line in table.splitlines() if line.lstrip().startswith("umik-"))
    return loaded, installed


def paths(purge):
    files = [SYSTEM / name for name in UNITS]
    files += [SYSTEM / (TEST + "." + ext) for ext in ("timer", "service")]
    files += [ROOT / "etc/logrotate.d/umik"]
    dirs = [ROOT / "opt/umik"]
    if purge:
        files += [SYSTEM / PORTAL, PANEL / "portal-link.conf", PANEL / "portal.conf"]
        files += entries(ROOT / "var/log", r"umik-update\.log(?:\.[0-9]+(?:\.gz)?)?")
        dirs += [ROOT / name for name in ("opt/umik-portal-link", "etc/umik-portal-link", "var/lib/umik", "etc/umik")]
        dirs += entries(ROOT / "var/backups", r"umik-setup-[0-9]{16,20}")
        dirs += entries(ROOT / "var/lib", r"umik-customer-fault-test-[0-9]+")
    return [p for p in files if os.path.lexists(p)], [p for p in dirs if os.path.lexists(p)]


def validate(files, dirs):
    mounts = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        mounts.append(Path(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), line.split()[4])))
    for p in files + dirs:
        if p.parent.resolve() != p.parent or p.is_symlink():
            raise RuntimeError(f"Нестандартная ссылка {p}. Проверьте путь вручную.")
        if p in dirs and not p.is_dir() or p in files and not p.is_file():
            raise RuntimeError(f"Проверьте тип объекта {p}.")
        if any(m == p or p in m.parents for m in mounts):
            raise RuntimeError(f"В {p} есть подключённый том. Удаление остановлено.")
    if not shutil.rmtree.avoids_symlink_attacks:
        raise RuntimeError("Для очистки требуется Raspberry Pi OS с поддержкой безопасного удаления каталогов.")


def confirm():
    print("ВНИМАНИЕ! Будут удалены записи, очереди, настройки, калибровка, токен и локальные ключи.")
    print("Сервер сохранит регистрацию. При новой установке возможен HTTP 409.")
    print("При необходимости сначала сохраните резервную копию на другом носителе.")
    with open("/dev/tty", "r", encoding="utf-8") as tty:
        print("Для необратимой очистки введите DELETE и нажмите Enter: ", end="", flush=True)
        if tty.readline().strip() != "DELETE":
            raise SystemExit("Отменено. Ничего не удалено.")


def remember_portal():
    # Only resume a pairing that we disable ourselves. This is a digest of
    # the public binding, never a copy of the SSH or transport credentials.
    folder = ROOT / "etc/umik-portal-link"
    binding = folder / "binding.json"
    if (not binding.is_file() or binding.resolve() != binding
            or folder.stat().st_uid != 0 or folder.stat().st_mode & 0o077):
        return
    if run("systemctl", "is-enabled", PORTAL, allow=(0, 1, 3, 4)).stdout.strip() != "enabled":
        return
    marker = folder / "removed.sha256"
    marker.unlink(missing_ok=True)
    with marker.open("xb") as stream:
        stream.write(hashlib.sha256(binding.read_bytes()).hexdigest().encode())


def cleanup_lte():
    if not shutil.which("nmcli"):
        return
    try:
        machine = (ROOT / "etc/machine-id").read_text().strip()
        if not re.fullmatch(r"[0-9a-f]{32}", machine):
            raise ValueError
        uid = str(uuid.uuid5(uuid.NAMESPACE_URL, "umik:lte:" + machine))
        lines = run("nmcli", "-t", "-e", "no", "-f", "UUID,TYPE,DEVICE,NAME", "connection", "show").stdout
        for line in lines.splitlines():
            ident, kind, device, name = line.split(":", 3)
            if name == "UMIK-Diagnostics":
                print("Отдельная точка доступа UMIK-Diagnostics сохранена. Проверьте её в NetworkManager.")
            if name != "UMIK-LTE" and ident != uid:
                continue
            if name != "UMIK-LTE" or kind != "gsm" or ident != uid or device:
                print("Сетевой профиль активен или изменён. Сохранён для защиты подключения.")
                continue
            active = run("nmcli", "-g", "UUID", "connection", "show", "--active").stdout.splitlines()
            if uid in active:
                print("Активное подключение UMIK-LTE сохранено.")
                continue
            run("nmcli", "connection", "delete", "uuid", uid)
            print("Удалён неактивный профиль UMIK-LTE.")
    except (ValueError, RuntimeError, OSError, subprocess.TimeoutExpired):
        print("Профиль UMIK-LTE не удалось проверить. Проверьте его в NetworkManager.")


def main():
    parser = argparse.ArgumentParser(prog="UMIK-Uninstall.sh", description="Без параметров только показывает план.")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--remove", action="store_true", help="Удалить программы, сохранить данные и настройки.")
    modes.add_argument("--purge", action="store_true", help="Удалить программы и локальные данные после подтверждения.")
    args = parser.parse_args()
    if os.geteuid() != 0 or not (ROOT / "run/systemd/system").is_dir():
        raise SystemExit("Запустите sudo bash UMIK-Uninstall.sh на Raspberry Pi с systemd.")
    preview = not args.remove and not args.purge
    files, dirs = paths(not args.remove)
    loaded, installed = inventory()
    names = loaded | installed
    instances = sorted(n for n in names if re.fullmatch(r"umik-customer-fault-test@[0-9]+\.(timer|service)", n))
    timers = [n for n in instances if n.endswith(".timer")]
    tests = [n for n in instances if n.endswith(".service")]
    services = [n for n in UNITS + [PORTAL] if n in names or (SYSTEM / n).is_file()]
    if not (files or dirs or services or instances):
        print("Стандартная установка UMIK не найдена.")
        return
    print("План полной очистки:" if not args.remove else "План удаления приложения с сохранением данных:")
    for name in timers + tests + services:
        print("  Служба или таймер:", name)
    for item in files + dirs:
        print("  Удалить:", item)
    print("Портал UMIK и его туннели отключатся. Запускайте с самой платы или через Raspberry Pi Connect.")
    if preview:
        print("Только просмотр. Изменений нет. --remove сохраняет данные, --purge удаляет их.")
        return
    if args.purge:
        confirm()
    descriptors = []
    for lock in LOCKS:
        fd = os.open(ROOT / lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        descriptors.append(fd)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RuntimeError("Некорректный файл блокировки.")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Сейчас идёт установка или обновление. Повторите позже.") from None
    if paths(not args.remove) != (files, dirs):
        raise RuntimeError("Состав установки изменился. Повторите запуск.")
    validate(files, dirs)
    for name in timers + tests + services:
        if name in loaded or name in installed or (SYSTEM / name).is_file():
            run("systemctl", "stop", name)
    for name in timers + services:
        if name in installed or (SYSTEM / name).is_file() or name in timers:
            if name == PORTAL and args.remove:
                remember_portal()
            run("systemctl", "disable", name)
    for name in timers + tests + services:
        result = run("systemctl", "is-active", "--quiet", name, allow=(0, 3, 4))
        if result.returncode == 0:
            raise RuntimeError("Не удалось остановить " + name)
    validate(files, dirs)
    for p in files:
        p.unlink(missing_ok=True)
    if args.purge and PANEL.is_dir() and not PANEL.is_symlink() and not any(PANEL.iterdir()):
        PANEL.rmdir()
    run("systemctl", "daemon-reload")
    for p in dirs:
        if p.exists():
            shutil.rmtree(p)
    if args.purge:
        cleanup_lte()
        print("UMIK и локальные данные удалены. Прибор на бэке и ключи GitHub не изменены.")
    else:
        print("Приложение удалено. Данные и настройки сохранены. Если была привязка портала, служба отключена.")
    print("Системные пакеты, учётные записи, обычный SSH и файлы в домашних папках сохранены.")


try:
    main()
except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
    sys.exit("Очистка не завершена. " + str(exc))
UMIK_UNINSTALL
# END UMIK UNINSTALL
        exit 1
        ;;
    *) cancel ;;
esac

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
if ! command -v git >/dev/null || ! command -v ssh-keygen >/dev/null || ! command -v ssh >/dev/null || \
   [[ ! -s /etc/ssl/certs/ca-certificates.crt ]] || ! python3 -IB -c 'import cryptography' 2>/dev/null; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y git openssh-client ca-certificates python3-cryptography
fi
umask 077
python3 -I -B -u - <<'UMIK_BOOTSTRAP'
import base64
import getpass
import json
import os
import re
import secrets
import ssl
import stat
import subprocess
import tempfile
import time
import warnings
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


def git_env(identity=KEY):
    # Do not allow system SSH agents to offer other keys.
    return dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
                GIT_SSH_COMMAND=(
        f"ssh -F /dev/null -i {identity} -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes "
        f"-o StrictHostKeyChecking=yes -o UserKnownHostsFile={PINS} -o GlobalKnownHostsFile=/dev/null "
        "-o HostKeyAlgorithms=ssh-ed25519 -o ConnectTimeout=8 -o ServerAliveInterval=10 -o ServerAliveCountMax=3"))


def accessible(identity=KEY):
    for remote in REMOTES:
        try:
            check = subprocess.run(["git", "ls-remote", "--exit-code", remote, "refs/heads/" + BRANCH],
                                   capture_output=True, env=git_env(identity), timeout=18)
        except subprocess.TimeoutExpired:
            continue
        if not check.returncode and re.fullmatch(rb"[0-9a-f]{40}\s+refs/heads/main\s*", check.stdout):
            return remote, check.stdout.split()[0].decode()
    return None


def read_install_key():
    # The random code grants read access. Never pass it through argv, env or HTTP.
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            code = getpass.getpass("Код установки UMIK (ввод скрыт, вставьте код и нажмите Enter): ").strip()
        except (EOFError, OSError, getpass.GetPassWarning):
            stop("Нужен интерактивный терминал Raspberry Pi для скрытого ввода кода.")
    if not code:
        stop("Ввод отменён. Сохранённые данные не изменены.")
    if not re.fullmatch(r"UMIK1-[A-Za-z0-9_-]{43}", code):
        stop("Проверьте формат кода установки и скопируйте его целиком.")
    raw = base64.urlsafe_b64decode(code[6:] + "=")
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != code[6:]:
        stop("Код установки повреждён. Скопируйте его целиком.")
    return Ed25519PrivateKey.from_private_bytes(raw).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption())


def code_access():
    installed = exists(KEY)
    if installed:
        print("Проверяю сохранённый доступ к проекту…")
        head = accessible()
        if head:
            return head
        print("Не удалось подтвердить сохранённый доступ. Для отмены нажмите Enter.")
    public = KEY.with_suffix(".pub")
    if os.path.lexists(public):
        info = public.lstat()
        if not installed or not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o022:
            stop("Проверьте права и состав файлов в /etc/umik/git.")
    material = read_install_key()
    with tempfile.TemporaryDirectory(dir=ACCESS, prefix="check-") as temp:
        candidate = Path(temp) / "id_ed25519"
        create_file(candidate, material)
        print("Проверяю доступ к проекту…")
        head = accessible(candidate)
        if not head:
            stop("Доступ не подтверждён. Проверьте код и интернет. Сохранённые данные не изменены.")
        if installed:
            backup = ACCESS / ("previous-" + secrets.token_hex(8))
            os.link(KEY, backup)
            if os.path.lexists(public):
                os.replace(public, backup.with_suffix(".pub"))
            os.replace(candidate, KEY)
        else:
            os.link(candidate, KEY)
    print("Доступ подтверждён. Повторный ввод для обновлений не требуется.")
    return head


def automatic_access():
    print("Проверяю подключение к проекту…")
    for delay in (0, 2, 5):
        time.sleep(delay)
        head = accessible()
        if head:
            return head
    stop("Не удалось скачать проект. Проверьте сеть и доступ в карточке прибора. Профиль сохранён.")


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
    pending = exists(PENDING)
    if pending and PENDING.read_bytes() != serial.encode():
        stop("Незавершённая регистрация принадлежит другой плате.")
    if ACTIVATION is None and exists(REQUEST_ID):
        stop("Начата персональная установка. Запустите тот же файл из карточки прибора.")
    if ACTIVATION is not None and not exists(KEY):
        if os.path.lexists(str(KEY)+".pub"):
            stop("Обнаружена неполная пара ключей Git. Проверьте /etc/umik/git.")
        if not exists(PENDING):
            create_file(PENDING, serial.encode())
            pending = True
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "UMIK", "-f", str(KEY)],
                       check=True, stdin=subprocess.DEVNULL)
    if ACTIVATION is not None:
        ensure_profile(serial)
        head = automatic_access()
    else:
        head = code_access()
        if pending or exists(PROFILE) or not os.path.lexists(CONFIG / "device.json"):
            ensure_profile(serial)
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
