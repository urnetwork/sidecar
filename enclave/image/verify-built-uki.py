#!/usr/bin/env python3
"""Verify the early firewall in the UKI selected by the built disk's UEFI boot path."""

import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


EFI_PARTITION_TYPE = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
EFI_BOOT_PATH = "efi/boot/bootx64.efi"
EARLY_HOOK = "00-early-firewall.sh"


def read_boot_uki(image, esp):
    if not image.is_file() or image.is_symlink():
        raise ValueError("the built guest disk is missing")
    table = json.loads(subprocess.check_output(["sfdisk", "--json", image]))["partitiontable"]
    if table["label"] != "gpt" or table["unit"] != "sectors" or table["sectorsize"] not in (512, 4096):
        raise ValueError("the built guest disk needs a GPT with a known sector size")
    partitions = [part for part in table["partitions"] if part["type"].lower() == EFI_PARTITION_TYPE]
    if len(partitions) != 1:
        raise ValueError("the built guest disk needs exactly one EFI partition")
    partition = partitions[0]
    offset = partition["start"] * table["sectorsize"]
    end = offset + partition["size"] * table["sectorsize"]
    if not 0 < offset < end <= image.stat().st_size:
        raise ValueError("the disk's EFI partition exceeds the built guest disk")
    # Extract from the raw disk which will be published, at the EFI partition's byte offset.
    subprocess.run(["mcopy", "-s", "-i", f"{image}@@{offset}", "::/*", esp], check=True)
    efi_files = sorted(path for path in esp.rglob("*") if path.is_file() and path.suffix.lower() == ".efi")
    selected = [path for path in efi_files if path.relative_to(esp).as_posix().lower() == EFI_BOOT_PATH]
    if len(selected) != 1 or len(efi_files) != 1:
        raise ValueError("the EFI partition needs a single x86-64 fallback UKI")
    return selected[0]


def verify_cmdline(recipe, cmdline):
    expected_line = next(line for line in (recipe / "guest/mkosi.conf").read_text().splitlines()
                         if line.startswith("KernelCommandLine="))
    expected = expected_line.split("=", 1)[1].split()
    actual = cmdline.read_bytes().rstrip(b"\0").decode("ascii").split()
    for argument in expected:
        if actual.count(argument) != 1:
            raise ValueError(f"the boot UKI command line needs {argument}")
    for argument in actual:
        if argument in expected:
            continue
        # mkosi can append selectors for the filesystem it builds.
        if not re.fullmatch(r"roothash=[0-9a-fA-F]{64}|root=(?:gpt-auto|PARTUUID=[0-9a-fA-F-]{36})", argument):
            raise ValueError("the boot UKI has an unapproved kernel argument")


def verify_initrd(recipe, initrd, unpack):
    subprocess.run(["lsinitrd", "--unpack", initrd], cwd=unpack, check=True)
    hook_candidates = (unpack / "usr/lib/dracut/hooks/cmdline", unpack / "lib/dracut/hooks/cmdline")
    hooks = {candidate.resolve() for candidate in hook_candidates if candidate.is_dir()}
    if len(hooks) != 1:
        raise ValueError("the boot UKI initrd needs one Dracut cmdline hook directory")
    cmdline_hooks = hooks.pop()
    if not cmdline_hooks.is_relative_to(unpack) or any(path.name < EARLY_HOOK for path in cmdline_hooks.glob("*.sh")):
        raise ValueError("the firewall must be the first Dracut cmdline hook in the boot UKI initrd")

    for installed, expected in (
        (cmdline_hooks / EARLY_HOOK, recipe / "dracut/early-firewall.sh"),
        (unpack / "etc/ur-enclave-early-firewall.nft", recipe / "dracut/early-firewall.nft"),
    ):
        if (installed.is_symlink() or not installed.resolve().is_relative_to(unpack) or not installed.is_file() or
                installed.read_bytes() != expected.read_bytes()):
            raise ValueError(f"the boot UKI initrd lacks the measured {expected.name}")
    for executable in (cmdline_hooks / EARLY_HOOK, unpack / "usr/sbin/nft"):
        if (not executable.resolve().is_relative_to(unpack) or not executable.is_file() or
                not executable.stat().st_mode & stat.S_IXUSR):
            raise ValueError(f"the boot UKI initrd lacks an executable {executable.name}")


def verify(image, recipe):
    with tempfile.TemporaryDirectory(prefix="ur-enclave-uki-") as temporary:
        work = Path(temporary).resolve()
        esp = work / "esp"
        unpack = work / "initramfs"
        esp.mkdir()
        unpack.mkdir()
        uki = read_boot_uki(image, esp)
        kernel, initrd, cmdline = (work / name for name in ("linux", "initrd", "cmdline"))
        subprocess.run(["objcopy", "--dump-section", f".linux={kernel}", "--dump-section", f".initrd={initrd}",
                        "--dump-section", f".cmdline={cmdline}", uki, work / "copy.efi"], check=True)
        if not all(section.is_file() and section.stat().st_size for section in (kernel, initrd, cmdline)):
            raise ValueError("the boot UKI is missing its kernel, initrd or command line section")
        verify_cmdline(recipe, cmdline)
        verify_initrd(recipe, initrd, unpack)


try:
    image, recipe = (Path(argument).absolute() for argument in sys.argv[1:])
    verify(image, recipe)
except (KeyError, OSError, RuntimeError, StopIteration, TypeError, ValueError, subprocess.CalledProcessError) as err:
    sys.exit(f"enclave guest UKI verification: {err}")
