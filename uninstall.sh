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
