#!/usr/bin/env python3
"""Check the service manager's boot and activation units in an offline root."""

from collections import deque
import os
from pathlib import Path
import re
import shlex
import sys


UNIT_PATHS = (
    "etc/systemd/system.control", "run/systemd/system.control", "run/systemd/transient",
    "run/systemd/generator.early", "etc/systemd/system", "etc/systemd/system.attached",
    "run/systemd/system", "run/systemd/system.attached", "run/systemd/generator",
    "usr/local/lib/systemd/system", "usr/lib/systemd/system", "lib/systemd/system",
    "run/systemd/generator.late",
)

LOCAL_SOCKETS = {
    "systemd-journald.socket": {
        ("ListenStream", "/run/systemd/journal/stdout"),
        ("ListenDatagram", "/run/systemd/journal/socket"),
    },
    "systemd-journald-dev-log.socket": {("ListenDatagram", "/run/systemd/journal/dev-log")},
    "systemd-journald-audit.socket": {("ListenNetlink", "audit 1")},
    "systemd-udevd-control.socket": {("ListenSequentialPacket", "/run/udev/control")},
    "systemd-udevd-kernel.socket": {("ListenNetlink", "kobject-uevent 1")},
    "dbus.socket": {("ListenStream", "/run/dbus/system_bus_socket")},
}

BASE_UNITS = frozenset("""
    -.slice system.slice emergency.target run-lock.mount kmod-static-nodes.service
    default.target basic.target cryptsetup.target cryptsetup-pre.target integritysetup.target
    local-fs.target local-fs-pre.target multi-user.target paths.target remote-fs.target
    remote-fs-pre.target slices.target sockets.target swap.target sysinit.target timers.target
    veritysetup.target shutdown.target umount.target final.target
    network-pre.target network.target network-online.target nss-lookup.target nss-user-lookup.target
    time-set.target time-sync.target first-boot-complete.target
    dev-hugepages.mount dev-mqueue.mount proc-sys-fs-binfmt_misc.mount
    proc-sys-fs-binfmt_misc.automount sys-kernel-config.mount sys-kernel-debug.mount
    sys-kernel-tracing.mount tmp.mount
    systemd-journald.service systemd-journal-flush.service systemd-journal-catalog-update.service
    systemd-udevd.service systemd-udev-trigger.service systemd-udev-load-credentials.service
    systemd-udev-settle.service systemd-remount-fs.service systemd-modules-load.service
    systemd-sysctl.service systemd-tmpfiles-setup.service systemd-tmpfiles-setup-dev.service
    systemd-tmpfiles-setup-dev-early.service systemd-tmpfiles-clean.service systemd-tmpfiles-clean.timer
    systemd-binfmt.service systemd-machine-id-commit.service systemd-random-seed.service
    systemd-update-utmp.service systemd-update-utmp-runlevel.service systemd-update-done.service
    systemd-pstore.service systemd-hwdb-update.service systemd-machined.service dbus.service
""".split())

ACTIVATES = frozenset(("Wants", "Requires", "Requisite", "BindsTo", "Upholds", "OnSuccess", "OnFailure"))
DEPENDENCY_DIRS = (".wants", ".requires", ".upholds")
IMPLICIT_SERVICE = {"socket": ("Socket", "Service"), "timer": ("Timer", "Unit"), "path": ("Path", "Unit")}
UNIT_NAME = re.compile(r"[a-zA-Z0-9_.@:-]+\.[a-z]+\Z")
BOOT_UNIT = "ur-enclave-boot.service"
REGULAR_UNITS = ("service", "socket", "path", "timer", "mount", "automount", "swap")


def directives(path):
    section = None
    prefix = ""
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.endswith("\\"):
            prefix += line[:-1] + " "
            continue
        line = prefix + line
        prefix = ""
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        key, equals, value = line.partition("=")
        if section is None or not equals:
            raise ValueError(f"malformed directive in {path.name}")
        yield section, key.strip(), value.strip()
    if prefix:
        raise ValueError(f"incomplete directive in {path.name}")


def unit_words(value):
    if "\\" in value or "%" in value:
        raise ValueError("unresolved unit name in an activation directive")
    names = shlex.split(value)
    if any(not UNIT_NAME.fullmatch(name) for name in names):
        raise ValueError("invalid unit name in an activation directive")
    return names


def rooted(root, relative):
    """Resolve an image path using the image's own root for absolute symlinks."""
    parts = deque(Path(relative).parts)
    resolved = root
    link_count = 0
    while parts:
        part = parts.popleft()
        if part == "/":
            resolved = root
        elif part == "..":
            if resolved == root:
                raise ValueError("a boot path leaves the image root")
            resolved = resolved.parent
        else:
            candidate = resolved / part
            if not candidate.is_symlink():
                resolved = candidate
                continue
            link_count += 1
            if link_count > 40:
                raise ValueError("a boot path has too many symlinks")
            parts.extendleft(reversed(candidate.readlink().parts))
    return resolved


class UnitPolicy:
    def __init__(self, root, role):
        self.root = root.resolve(strict=True)
        self.role = role
        self.dirs = []
        for name in UNIT_PATHS:
            directory = self.inside(self.root / name)
            if directory.is_dir() and directory not in self.dirs:
                self.dirs.append(directory)
        self.vendor_dirs = {self.inside(self.root / name) for name in ("usr/lib/systemd/system", "lib/systemd/system")}
        entries = {}
        for directory in self.dirs:
            for path in directory.iterdir():
                if UNIT_NAME.fullmatch(path.name) and (path.is_symlink() or path.is_file()):
                    entries.setdefault(path.name, path)
        self.aliases = {}
        for name, path in entries.items():
            if not path.is_symlink() or os.readlink(path) == "/dev/null":
                continue
            target = self.link_target(path)
            if target.name != name and self.inside(target.parent) in self.dirs:
                suffix = name.rsplit(".", 1)[1]
                if target.suffix == f".{suffix}" and UNIT_NAME.fullmatch(target.name):
                    self.aliases[name] = target.name
        self.alias_names = {}
        for alias in self.aliases:
            self.alias_names.setdefault(self.canonical(alias), set()).add(alias)

    def inside(self, path):
        return rooted(self.root, path.relative_to(self.root))

    def link_target(self, path):
        target = Path(os.readlink(path))
        if target.is_absolute():
            return self.root.joinpath(*target.parts[1:])
        return path.parent / target

    def canonical(self, name):
        visited = set()
        while name in self.aliases:
            if name in visited:
                raise ValueError(f"unit alias loop for {name}")
            visited.add(name)
            name = self.aliases[name]
        return name

    def fragment(self, names):
        for name in names:
            for directory in self.dirs:
                path = directory / name
                visited = set()
                while path.is_symlink():
                    if os.readlink(path) == "/dev/null":
                        return None, True
                    if path in visited:
                        raise ValueError(f"unit symlink loop for {name}")
                    visited.add(path)
                    target = self.link_target(path)
                    if self.canonical(target.name) != self.canonical(name):
                        raise ValueError(f"activation alias {name} names a different unit")
                    path = self.inside(target.parent) / target.name
                    if path.parent not in self.dirs:
                        raise ValueError(f"unit symlink for {name} leaves the unit path")
                    name = target.name
                if path.is_file():
                    return path, path.stat().st_size == 0
                if visited or path.exists():
                    raise ValueError(f"missing regular unit {path.name}")
        return None, False

    def dropins(self, name, template):
        names = [name, *sorted(self.alias_names.get(name, ()))]
        if template is not None:
            names.extend((template, *sorted(self.alias_names.get(template, ()))))
        prefixes = set()
        for unit in names:
            stem, suffix = unit.rsplit(".", 1)
            while "-" in stem:
                stem = stem.rsplit("-", 1)[0]
                prefixes.add(f"{stem}-.{suffix}")
        names.extend(sorted(prefixes))
        names.append(name.rsplit(".", 1)[1])
        # Retain potentially effective directives across alias and dash-prefix drop-ins.
        for dropin_name in dict.fromkeys(names):
            seen = set()
            for directory in self.dirs:
                dropin_dir = self.inside(directory / f"{dropin_name}.d")
                for path in sorted(dropin_dir.glob("*.conf")):
                    if path.name in seen:
                        continue
                    seen.add(path.name)
                    if path.is_symlink() and os.readlink(path) == "/dev/null":
                        continue
                    path = self.inside(path)
                    if not path.is_file():
                        raise ValueError(f"missing regular drop-in {path.name}")
                    yield path

    def activations(self, name, fragment, dropins):
        stem, suffix = name.rsplit(".", 1)
        trigger = IMPLICIT_SERVICE.get(suffix)
        use_default = trigger is not None
        sources = [fragment] if fragment is not None else []
        sources.extend(dropins)
        for path in sources:
            dropin = path != fragment
            if name == BOOT_UNIT and dropin:
                raise ValueError("the measured boot service has overrides")
            for section, key, value in directives(path):
                if dropin and key.startswith("Exec") and section in ("Service", "Socket", "Mount", "Swap"):
                    raise ValueError(f"{name} overrides an executable command")
                if (section == "Unit" and key in ACTIVATES) or (section, key) == ("Service", "Sockets"):
                    yield from unit_words(value)
                elif (section, key) == trigger:
                    if value:
                        names = unit_words(value)
                        if len(names) != 1 or names[0] != value:
                            raise ValueError(f"{name} has an invalid activation target")
                        yield names[0]
                    # Also check the implicit target if a potentially effective drop-in clears the setting.
                    if not dropin or not value:
                        use_default = not value
                elif section == "Socket" and key.startswith("Listen") and value:
                    if (key, value) not in LOCAL_SOCKETS.get(name, ()):
                        raise ValueError(f"{name} declares a listener outside the staged unit policy")
                elif section == "Socket" and key == "Accept" and value not in ("", "no", "false", "0", "off"):
                    raise ValueError(f"{name} activates per-connection services")
        if fragment is not None and use_default:
            yield f"{stem}.service"

    def verify(self):
        default = self.root / "etc/systemd/system/default.target"
        if not default.is_symlink() or os.readlink(default) != "/usr/lib/systemd/system/multi-user.target":
            raise ValueError("the default target must be the measured multi-user target")
        target = self.inside(self.root / "usr/lib/systemd/system/multi-user.target")
        if any(self.fragment([name]) != (target, False) for name in ("default.target", "multi-user.target")):
            raise ValueError("the multi-user boot target is missing or overridden")

        # Include the manager's implicit service dependencies and inspect all installed activation links.
        pending = ["default.target", "multi-user.target", "basic.target", "sysinit.target"]
        if self.role == "guest":
            boot = self.root / "etc/systemd/system" / BOOT_UNIT
            if self.canonical(BOOT_UNIT) != BOOT_UNIT or self.fragment([BOOT_UNIT]) != (boot, False):
                raise ValueError("the staged boot service is missing or overridden")
            pending.append(BOOT_UNIT)
        for directory in self.dirs:
            for pattern in ("*.socket", "*.mount", "*.automount", "*.swap"):
                pending.extend(path.name for path in directory.glob(pattern))
            for suffix in DEPENDENCY_DIRS:
                for activation in directory.glob(f"*{suffix}"):
                    for path in self.inside(activation).iterdir():
                        if path.is_symlink():
                            target = self.link_target(path)
                            if self.canonical(target.name) != self.canonical(path.name) or self.inside(target.parent) not in self.dirs:
                                raise ValueError(f"activation alias {path.name} names a different unit")
                        pending.append(path.name)

        checked = set()
        while pending:
            name = self.canonical(pending.pop())
            if name in checked:
                continue
            checked.add(name)
            if not UNIT_NAME.fullmatch(name):
                raise ValueError(f"invalid unit name {name}")
            stem, suffix = name.rsplit(".", 1)
            template = f"{stem.split('@', 1)[0]}@.{suffix}" if "@" in stem and not stem.endswith("@") else None
            fragment, masked = self.fragment([name, template] if template else [name])
            if masked:
                if name in ("default.target", "multi-user.target", BOOT_UNIT) and self.role == "guest":
                    raise ValueError(f"{name} is masked")
                continue
            if name not in BASE_UNITS and name not in LOCAL_SOCKETS and not (self.role == "guest" and name == BOOT_UNIT):
                raise ValueError(f"{name} is outside the enabled unit policy")
            if fragment is not None and suffix in REGULAR_UNITS and name != BOOT_UNIT and fragment.parent not in self.vendor_dirs:
                raise ValueError(f"{name} overrides a vendor unit fragment")
            pending.extend(self.activations(name, fragment, self.dropins(name, template)))


if __name__ == "__main__":
    try:
        role, root = sys.argv[1:]
        UnitPolicy(Path(root), role).verify()
    except (OSError, ValueError, RuntimeError) as err:
        sys.exit(f"enclave staged unit policy: {err}")
