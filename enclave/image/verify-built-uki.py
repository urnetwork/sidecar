#!/usr/bin/env python3
"""Bind the disk's UEFI boot image to the locked guest packages and early firewall recipe."""

import hashlib
import json
from pathlib import Path
import posixpath
import re
from runpy import run_path
import stat
import struct
import subprocess
import sys
import tempfile
from uuid import UUID
import zlib


PARTITIONS = {
    "esp": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
    "root": "4f68bce3-e8cd-4db1-96e7-fbcaf984b709",
    "verity": "2c7357ed-ebd2-46d9-aec1-23d437ec2bf5",
}
EFI_BOOT_PATH = "efi/boot/bootx64.efi"
EARLY_HOOK = "00-early-firewall.sh"
UKI_DATA = frozenset(".linux .initrd .cmdline .osrel .uname .sbat .pcrsig .pcrpkey .splash".split())
EXECUTABLE = 0x20000000

unit_lookup = run_path(str(Path(__file__).resolve().with_name("verify-staged-units.py")))
UnitPolicy, rooted = unit_lookup["UnitPolicy"], unit_lookup["rooted"]


def digest(path, algorithm="sha256"):
    value = hashlib.new(algorithm)
    with path.open("rb") as contents:
        for block in iter(lambda: contents.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def locked_file(root, package, pattern):
    info = root / "var/lib/dpkg/info"
    records = [path for path in (info / f"{package}.md5sums", info / f"{package}:amd64.md5sums") if path.is_file()]
    if len(records) != 1:
        raise ValueError(f"no package checksum record for {package}")
    matches = []
    for line in records[0].read_text().splitlines():
        checksum, name = line.split(maxsplit=1)
        if re.fullmatch(pattern, name):
            candidate = rooted(root, name)
            if not candidate.is_file() or digest(candidate, "md5") != checksum:
                raise ValueError(f"{name} differs from the installed {package} package")
            matches.append(candidate)
    if len(matches) != 1:
        raise ValueError(f"{package} must provide one boot file matching {pattern}")
    return matches[0]


def read_pe(path):
    with path.open("rb") as asset:
        dos = asset.read(64)
        if len(dos) != 64 or dos[:2] != b"MZ":
            raise ValueError("the boot EFI file lacks a PE header")
        offset, = struct.unpack_from("<I", dos, 60)
        asset.seek(offset)
        signature, machine, count, _, _, _, opt_size, flags = struct.unpack("<4sHHIIIHH", asset.read(24))
        if signature != b"PE\0\0" or machine != 0x8664 or not flags & 2 or not 0 < count <= 96:
            raise ValueError("the boot EFI file is not an executable x86-64 PE image")
        optional = asset.read(opt_size)
        magic, = struct.unpack_from("<H", optional)
        subsystem, = struct.unpack_from("<H", optional, 68)
        entry, = struct.unpack_from("<I", optional, 16)
        if magic != 0x20B or subsystem != 10:
            raise ValueError("the boot EFI file is not a PE32+ EFI application")
        header_end = offset + 24 + opt_size + 40 * count
        file_size = path.stat().st_size
        sections = {}
        for _ in range(count):
            fields = struct.unpack("<8sIIIIIIHHI", asset.read(40))
            name = fields[0].rstrip(b"\0").decode("ascii")
            size, address, raw_size, start = fields[1:5]
            flags = fields[-1]
            if not name or name in sections or (raw_size and not header_end <= start < start + raw_size <= file_size):
                raise ValueError("the boot EFI file has invalid sections")
            sections[name] = (size, address, raw_size, start, flags)
        disk = sorted((start, start + raw_size) for _, _, raw_size, start, _ in sections.values() if raw_size)
        memory = sorted((address, address + max(size, raw_size))
                        for size, address, raw_size, _, _ in sections.values() if size or raw_size)
        if any(end > next_start for ranges in (disk, memory)
               for (_, end), (next_start, _) in zip(ranges, ranges[1:])):
            raise ValueError("the boot EFI file has overlapping sections")
        if not any(flags & EXECUTABLE and address <= entry < address + size
                   for size, address, _, _, flags in sections.values()):
            raise ValueError("the boot EFI entry is outside its executable sections")
        return entry, sections


def section_bytes(path, section):
    size, _, raw_size, start, _ = section
    with path.open("rb") as asset:
        asset.seek(start)
        return asset.read(min(size, raw_size))


def stub_identity(path, entry, sections, included):
    return {
        "entry": entry,
        "sections": {
            name: [sections[name][0], sections[name][1], sections[name][-1],
                   hashlib.sha256(section_bytes(path, sections[name])).hexdigest()]
            for name in sorted(included)
        },
    }


def record_reference(root, destination):
    kernel = locked_file(root, "linux-image-ur-enclave", r"boot/vmlinuz-[^/]+-ur-enclave")
    stub = locked_file(root, "systemd-boot-efi", r"(?:usr/)?lib/systemd/boot/efi/linuxx64\.efi\.stub")
    stable = {
        "init": locked_file(root, "systemd", r"(?:usr/)?lib/systemd/systemd"),
        "target": locked_file(root, "systemd", r"(?:usr/)?lib/systemd/system/initrd\.target"),
        "unit": locked_file(root, "dracut-core", r"(?:usr/)?lib/dracut/modules\.d/[^/]+/dracut-cmdline\.service"),
        "runner": locked_file(root, "dracut-core", r"(?:usr/)?lib/dracut/modules\.d/[^/]+/dracut-cmdline\.sh"),
        "library": locked_file(root, "dracut-core", r"(?:usr/)?lib/dracut/modules\.d/[^/]+/dracut-lib\.sh"),
        "nft": locked_file(root, "nftables", r"usr/sbin/nft"),
    }
    entry, sections = read_pe(stub)
    reference = {name: digest(path) for name, path in stable.items()}
    reference["kernel"] = digest(kernel)
    reference["stub"] = stub_identity(stub, entry, sections, set(sections) - UKI_DATA)
    reference["shells"] = {name: digest(locked_file(root, name, rf"(?:usr/)?bin/{name}")) for name in ("bash", "dash")}
    with destination.open("x") as output:
        json.dump(reference, output, sort_keys=True)


def disk_layout(image):
    if not image.is_file() or image.is_symlink():
        raise ValueError("the built guest disk is missing")
    table = json.loads(subprocess.check_output(["sfdisk", "--json", image]))["partitiontable"]
    sector_size = table["sectorsize"]
    if table["label"] != "gpt" or table["unit"] != "sectors" or sector_size not in (512, 4096):
        raise ValueError("the built guest disk needs a GPT with a known sector size")
    locations = {}
    identifiers = {}
    for name, kind in PARTITIONS.items():
        matches = [part for part in table["partitions"] if part["type"].lower() == kind]
        if len(matches) != 1:
            raise ValueError(f"the built guest disk needs one {name} GPT partition")
        part = matches[0]
        start = part["start"] * sector_size
        end = start + part["size"] * sector_size
        if not 0 < start < end <= image.stat().st_size:
            raise ValueError(f"the {name} partition exceeds the built guest disk")
        locations[name] = (start, end)
        identifiers[name] = UUID(part["uuid"])
    spans = sorted(locations.values())
    if any(end > after for (_, end), (after, _) in zip(spans, spans[1:])):
        raise ValueError("the built guest disk has overlapping boot partitions")
    if len(set(identifiers.values())) != len(identifiers):
        raise ValueError("the built guest disk has repeated partition IDs")
    return locations["esp"][0], identifiers


def read_boot_uki(image, esp, offset):
    subprocess.run(["mcopy", "-s", "-i", f"{image}@@{offset}", "::/*", esp], stdout=sys.stderr, check=True)
    files = sorted(path for path in esp.rglob("*") if path.is_file() and path.suffix.lower() == ".efi")
    if len(files) != 1 or files[0].relative_to(esp).as_posix().lower() != EFI_BOOT_PATH:
        raise ValueError("the EFI partition needs a single x86-64 fallback UKI")
    return files[0]


def verify_cmdline(recipe, cmdline, identifiers):
    line = next(line for line in (recipe / "guest/mkosi.conf").read_text().splitlines()
                if line.startswith("KernelCommandLine="))
    expected = line.split("=", 1)[1].split()
    actual = cmdline.rstrip(b"\0").decode("ascii").split()
    for argument in expected:
        if actual.count(argument) != 1:
            raise ValueError(f"the boot UKI command line needs {argument}")
    extra = {}
    for argument in actual:
        if argument in expected:
            continue
        key, equals, value = argument.partition("=")
        if not equals or key in extra or key not in ("roothash", "root", "systemd.verity_root_data", "systemd.verity_root_hash"):
            raise ValueError("the boot UKI has an unapproved or repeated kernel argument")
        extra[key] = value
    # systemd-repart derives the data and hash partition IDs from the two halves of the verity digest.
    if extra.get("roothash", "").lower() != identifiers["root"].hex + identifiers["verity"].hex:
        raise ValueError("the boot UKI roothash does not bind the disk's root and verity partitions")
    root, verity = identifiers["root"], identifiers["verity"]
    # With roothash=, systemd's verity generator defaults to /dev/mapper/root.
    if extra.get("root", "/dev/mapper/root") != "/dev/mapper/root":
        raise ValueError("the boot UKI root selector bypasses the verity mapping")
    for key, identifier in (("systemd.verity_root_data", root), ("systemd.verity_root_hash", verity)):
        if key in extra and extra[key].lower() not in (f"partuuid={identifier}", f"/dev/disk/by-partuuid/{identifier}"):
            raise ValueError(f"the boot UKI {key} selector names another device")


def check_locked(path, reference, name, executable=False, elf=False):
    if not path.is_file() or digest(path) != reference[name]:
        raise ValueError(f"the boot UKI initrd {name} differs from the locked guest package")
    if executable and not path.stat().st_mode & stat.S_IXUSR:
        raise ValueError(f"the boot UKI initrd {name} is not executable")
    if elf:
        with path.open("rb") as asset:
            header = asset.read(20)
        if header[:7] != b"\x7fELF\x02\x01\x01" or header[16:20] not in (b"\x02\0\x3e\0", b"\x03\0\x3e\0"):
            raise ValueError(f"the boot UKI initrd {name} is not an x86-64 ELF executable")


def check_shell(unpack, script, reference):
    with script.open("rb") as stream:
        shebang = stream.readline().strip().decode("ascii")
    if not re.fullmatch(r"#!\s*/(?:usr/)?bin/(?:sh|bash|dash)", shebang):
        raise ValueError(f"the boot UKI initrd {script.name} has an unapproved interpreter")
    shell = rooted(unpack, shebang[2:].strip())
    check_locked(shell, {shell.name: reference["shells"].get(shell.name)}, shell.name, executable=True, elf=True)


def verify_initrd_archive(payload):
    # lsinitrd can skip an early CPIO. Verify one gzip member and one CPIO before asking it to unpack.
    if not payload.startswith(b"\x1f\x8b"):
        raise ValueError("the boot UKI initrd has an unexpected leading archive or compression")
    block_size = 1024 * 1024
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    with tempfile.TemporaryFile() as archive:
        offset = 0
        while offset < len(payload) and not decoder.eof:
            compressed = payload[offset:offset + block_size]
            offset += len(compressed)
            while compressed and not decoder.eof:
                archive.write(decoder.decompress(compressed, block_size))
                compressed = decoder.unconsumed_tail
        if not decoder.eof or any(decoder.unused_data) or any(memoryview(payload)[offset:]):
            raise ValueError("the boot UKI initrd needs exactly one gzip member")

        archive_size = archive.tell()
        archive.seek(0)
        paths = set()
        while True:
            header = archive.read(110)
            if len(header) != 110 or header[:6] != b"070701":
                raise ValueError("the boot UKI initrd needs one complete newc CPIO archive")
            data_size = int(header[54:62], 16)
            name_size = int(header[94:102], 16)
            if data_size < 0 or not 1 <= name_size <= 4096:
                raise ValueError("the boot UKI initrd has a malformed CPIO entry")
            name = archive.read(name_size)
            if len(name) != name_size or not name.endswith(b"\0") or b"\0" in name[:-1]:
                raise ValueError("the boot UKI initrd has a malformed CPIO path")
            name = name[:-1]
            path = posixpath.normpath(name)
            if not name or name.startswith(b"/") or b".." in name.split(b"/") or path in paths:
                raise ValueError("the boot UKI initrd has an unsafe or repeated CPIO path")
            paths.add(path)
            data_end = (archive.tell() + 3) // 4 * 4 + data_size
            next_entry = (data_end + 3) // 4 * 4
            if next_entry > archive_size:
                raise ValueError("the boot UKI initrd has a truncated CPIO entry")
            archive.seek(next_entry)
            if name == b"TRAILER!!!":
                if data_size or any(any(block) for block in iter(lambda: archive.read(block_size), b"")):
                    raise ValueError("the boot UKI initrd has data after its CPIO trailer")
                return


def verify_initrd(recipe, initrd, unpack, reference):
    subprocess.run(["lsinitrd", "--unpack", initrd], cwd=unpack, stdout=sys.stderr, check=True)
    init = rooted(unpack, "/init")
    if init != rooted(unpack, "/usr/lib/systemd/systemd") or not rooted(unpack, "/etc/initrd-release").is_file():
        raise ValueError("the boot UKI initrd does not select the systemd initrd manager")
    check_locked(init, reference, "init", executable=True, elf=True)
    check_locked(rooted(unpack, "/usr/sbin/nft"), reference, "nft", executable=True, elf=True)

    units = UnitPolicy(unpack, "initrd")
    target_name, runner_name = "initrd.target", "dracut-cmdline.service"
    target, target_masked = units.fragment([target_name])
    unit, unit_masked = units.fragment([runner_name])
    if (target is None or target_masked or units.canonical(target_name) != target_name or
            units.canonical("default.target") != target_name or units.fragment(["default.target"]) != (target, False)):
        raise ValueError("the boot UKI initrd does not select the Dracut initrd target")
    if unit is None or unit_masked or units.canonical(runner_name) != runner_name:
        raise ValueError("the boot UKI initrd does not select the Dracut command line unit")
    if any(path for name in (target_name, runner_name) for path in units.dropins(name, None)):
        raise ValueError("the boot UKI initrd overrides the Dracut startup units")
    check_locked(target, reference, "target")
    check_locked(unit, reference, "unit")

    activations = (directory / f"{name}.{kind}" / "dracut-cmdline.service"
                   for directory in units.dirs for name in (target_name, *sorted(units.alias_names.get(target_name, ())))
                   for kind in ("wants", "requires"))
    if not any(path.is_symlink() and rooted(unpack, path.relative_to(unpack)) == unit for path in activations):
        raise ValueError("the boot UKI initrd does not activate the Dracut command line runner")
    commands = re.findall(r"(?m)^\s*ExecStart\s*=\s*-?(/(?:usr/)?bin/dracut-cmdline)\s*$", unit.read_text())
    if len(commands) != 1:
        raise ValueError("the boot UKI initrd does not select the expected Dracut command line runner")
    runner = rooted(unpack, commands[0])
    check_locked(runner, reference, "runner", executable=True)
    check_shell(unpack, runner, reference)
    script = runner.read_text()
    libraries = set(re.findall(r"(?:^|\s)\.\s+[\"']?(/(?:usr/)?lib/(?:dracut/)?dracut-lib\.sh)", script))
    if not libraries or not re.search(r"(?m)^\s*source_hook\s+cmdline(?:\s|$)", script):
        raise ValueError("the locked Dracut runner does not dispatch the command line hooks")
    for library in libraries:
        check_locked(rooted(unpack, library), reference, "library")

    hooks = {rooted(unpack, prefix) for prefix in ("/usr/lib/dracut/hooks/cmdline", "/lib/dracut/hooks/cmdline")}
    hooks = [directory for directory in hooks if directory.is_dir()]
    if len(hooks) != 1 or any(path.name < EARLY_HOOK for path in hooks[0].glob("*.sh")):
        raise ValueError("the firewall must be the first Dracut cmdline hook in the boot UKI initrd")
    for installed, expected in (
        (hooks[0] / EARLY_HOOK, recipe / "dracut/early-firewall.sh"),
        (rooted(unpack, "etc") / "ur-enclave-early-firewall.nft", recipe / "dracut/early-firewall.nft"),
    ):
        if installed.is_symlink() or not installed.is_file() or installed.read_bytes() != expected.read_bytes():
            raise ValueError(f"the boot UKI initrd lacks the measured {expected.name}")
    if not (hooks[0] / EARLY_HOOK).stat().st_mode & stat.S_IXUSR:
        raise ValueError("the boot UKI initrd lacks an executable firewall hook")
    check_shell(unpack, hooks[0] / EARLY_HOOK, reference)


def verify(image, recipe, reference_file):
    reference = json.loads(reference_file.read_text())
    with tempfile.TemporaryDirectory(prefix="ur-enclave-uki-") as temporary:
        work = Path(temporary).resolve()
        esp, unpack = work / "esp", work / "initramfs"
        esp.mkdir()
        unpack.mkdir()
        offset, identifiers = disk_layout(image)
        uki = read_boot_uki(image, esp, offset)
        entry, sections = read_pe(uki)
        if ".ucode" in sections:
            raise ValueError("the boot UKI contains a separate early initramfs archive")
        base = set(sections) - UKI_DATA
        if (stub_identity(uki, entry, sections, base) != reference["stub"] or
                any(sections[name][-1] & EXECUTABLE for name in (set(sections) & UKI_DATA))):
            raise ValueError("the boot UKI does not use the locked systemd EFI stub")
        payload = {name: section_bytes(uki, sections[name]) for name in (".linux", ".initrd", ".cmdline")}
        if not all(payload.values()) or hashlib.sha256(payload[".linux"]).hexdigest() != reference["kernel"]:
            raise ValueError("the boot UKI lacks the locked kernel, initrd or command line")
        verify_cmdline(recipe, payload[".cmdline"], identifiers)
        verify_initrd_archive(payload[".initrd"])
        initrd = work / "initrd"
        initrd.write_bytes(payload[".initrd"])
        verify_initrd(recipe, initrd, unpack, reference)
        # verify_cmdline bound the UKI's root hash to these two GPT ids.
        # Export it only after the rest of the embedded boot path passed.
        return identifiers["root"].hex + identifiers["verity"].hex


try:
    if sys.argv[1] == "--record-reference":
        root, destination = (Path(argument).absolute() for argument in sys.argv[2:])
        record_reference(root, destination)
    else:
        image, recipe, reference = (Path(argument).absolute() for argument in sys.argv[1:])
        print(verify(image, recipe, reference))
except (IndexError, KeyError, OSError, RuntimeError, StopIteration, TypeError, ValueError,
        struct.error, subprocess.CalledProcessError, zlib.error) as err:
    sys.exit(f"enclave guest UKI verification: {err}")
