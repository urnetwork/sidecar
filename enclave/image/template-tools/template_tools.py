#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""The check tools that program templates run in the agents' enclave (DESIGN-COMPUTE.md 41.8, 41.21).

    template_tools.py lock                     resolve TOOLS and write tools.lock beside this file (network, reads metadata
                                               and downloads what a publisher gives no SHA-256 for)
    template_tools.py fetch FILES              download what tools.lock names into the folder FILES (network)
    template_tools.py pack FILES OUT           write OUT/<tool>@<version>.tar for each tool, and OUT/tools.json and
                                               OUT/tools.sha256 for programtemplates/ and this folder. No network: it
                                               holds every file to tools.lock first

The tars are the same bytes wherever they are made. Only deadcode has no program of its publisher's: pack compiles it with
the pinned Go, so run pack in a container without network. Nothing else that was downloaded runs here.
"""

import base64
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile

HERE = Path(__file__).resolve().parent
LOCK = HERE / "tools.lock"
# program_settings.go TemplateToolMaxByteCount
MAX_BYTE_COUNT = 1024 * 1024 * 1024
# The app licence list's own names (sdk/licenses/main.go policyAllowed) and Rust's exception for LLVM. A tool or a
# package under any other licence stays out, so golangci-lint (GPL-3.0) isn't here, with nolintlint and depguard in it.
LICENCES = {"0BSD", "Apache-2.0", "BlueOak-1.0.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MIT", "MPL-2.0"}

GITHUB = "https://github.com/%s/releases/download/%s/%s"
RAW = "https://raw.githubusercontent.com/%s/%s/%s"
RUST = "https://static.rust-lang.org/dist/2026-11-27/%s-1.100.1-x86_64-unknown-linux-gnu.tar.xz"
GO_PROXY = "https://proxy.golang.org/%s/@v/%s.%s"


def part(url, sha256, to, kind="tar", strip=0, only=None, drop=None, mode=None):
    """One file of a publisher's: unpacked (tar, zip), or put in place as it is (raw)."""
    return {name: value for name, value in dict(
        url=url, sha256=sha256, to=to, kind=kind, strip=strip, only=only, drop=drop, mode=mode).items() if value}


def rust(component, folder, sha256, to):
    top = f"{component}-1.100.1-x86_64-unknown-linux-gnu/{folder}/"
    return part(RUST % component, sha256, to, strip=2, only=[top], drop=[top + "manifest.in"])


NODE, RUST_KEY, GO = "Node.js@24.24.0", "Rust@1.100.1", "Go@1.27.5"
SH = "#!/bin/sh\nd=${0%/*}\nd=${d%/*}\n"


def node_command(path):
    return SH + 'exec node "$d/node_modules/' + path + '" "$@"\n'


ESLINT = SH + 'exec node --import "$d/own-modules.mjs" "$d/node_modules/eslint/bin/eslint.js" "$@"\n'


VITEST_RUN = (HERE / "vitest-run.mjs").read_text()
VITEST = SH + 'exec node --import "$d/own-modules.mjs" "$d/node_modules/vitest/vitest.mjs" "$@"\n'


def python_command(call):
    # -I: neither the checkout nor the environment adds a module. The distribution's python3 is the one the wheels are for.
    return SH + "exec python3 -I -c 'import sys; d = sys.argv.pop(1); sys.argv[0] = d; sys.path.insert(0, d + \"/lib\"); " + call + "' \"$d\" \"$@\"\n"


# Lets a configuration in the checkout import what its tool brings: a checkout has no node_modules of its own.
OWN_MODULES = """import { registerHooks } from "node:module";
registerHooks({
  resolve(name, context, next) {
    try {
      return next(name, context);
    } catch (error) {
      if (/^(\\.|\\/|[a-z]+:)/.test(name)) throw error;
      return next(name, { ...context, parentURL: import.meta.url });
    }
  },
});
"""


def rust_command(path):
    # the compiler's own libraries lie in the toolchain, which is a tool of its own
    return SH + 'LD_LIBRARY_PATH="$(rustc --print sysroot)/lib" exec "$d/' + path + '" "$@"\n'


def adapted(command):
    return SH + f'exec python3 -I -B "$d/adapt.py" {command} "$d" "$@"\n'


# bin: a command's text, or where it lies in the tar. adapt: the same for a command that adapt.py answers for. npm and pip:
# what lock resolves with all it needs. names: what a template calls a command of the tool, as a tool of its own.
TOOLS = [
    dict(tool="Go", version="1.27.5", licence="BSD-3-Clause", parts=[
        part("https://go.dev/dl/go1.27.5.linux-amd64.tar.gz", "174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91", "go", strip=1, drop=["go/test/"])],
        bin={"go": "go/bin/go", "gofmt": "go/bin/gofmt"}, names=["go fix", "go mod tidy", "go fuzz"]),
    dict(tool="Node.js", version="24.24.0", licence="MIT", parts=[
        part("https://nodejs.org/dist/v24.24.0/node-v24.24.0-linux-x64.tar.xz", "e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17", "node", strip=1,
             only=["node-v24.24.0-linux-x64/bin/node", "node-v24.24.0-linux-x64/LICENSE"])],
        bin={"node": "node/bin/node"}),
    dict(tool="Rust", version="1.100.1", licence="MIT OR Apache-2.0", parts=[
        rust("rustc", "rustc", "e8e8f0a79da23a7526aea34f2da59e96ea8f51e4ef5e5a3831f71f41e63a495e", "rust"),
        rust("cargo", "cargo", "f0a81f7ea2e3238e85fadb3b9f5bc03111ed368697a04dd350567f6ed836d638", "rust"),
        rust("rust-std", "rust-std-x86_64-unknown-linux-gnu", "27c6ff8ce7d6a968dc98c74e0c214a92a1e7b61d7c2b027189040bc649a4bdc1", "rust")],
        bin={"cargo": "rust/bin/cargo", "rustc": "rust/bin/rustc", "rustdoc": "rust/bin/rustdoc"}),

    dict(tool="gofumpt", version="0.12.0", licence="BSD-3-Clause", needs=[GO], parts=[
        part(GITHUB % ("mvdan/gofumpt", "v0.12.0", "gofumpt_v0.12.0_linux_amd64"), "3bc4fcad497439918f5f56d4987de4709a99da0a355e6bec13a7278532b01d38", "bin/gofumpt", "raw", mode=0o755),
        part(RAW % ("mvdan/gofumpt", "v0.12.0", "LICENSE"), None, "share/gofumpt/LICENSE", "raw"),
        part(RAW % ("mvdan/gofumpt", "v0.12.0", "LICENSE.google"), None, "share/gofumpt/LICENSE.google", "raw")]),
    dict(tool="staticcheck", version="2026.2.2", licence="MIT", needs=[GO], parts=[
        part(GITHUB % ("dominikh/go-tools", "2026.2.2", "staticcheck_linux_amd64.tar.gz"), "14c081e0f0d05b5a4d4c53fd3d357d4a5af9d20501465fefc9024ee828d3aa5c", "staticcheck", strip=1)],
        bin={"staticcheck": "staticcheck/staticcheck"}),
    dict(tool="Biome", version="2.6.10", licence="MIT OR Apache-2.0", parts=[
        part(GITHUB % ("biomejs/biome", "%40biomejs%2Fbiome%402.6.10", "biome-linux-x64-musl"), "560c8abd9d0d3de7f38ec43dc22e34fce94201ff8fc8bde4ba62d6d599afee1c", "bin/biome", "raw", mode=0o755),
        part(RAW % ("biomejs/biome", "%40biomejs%2Fbiome%402.6.10", "LICENSE-MIT"), None, "share/biome/LICENSE-MIT", "raw"),
        part(RAW % ("biomejs/biome", "%40biomejs%2Fbiome%402.6.10", "LICENSE-APACHE"), None, "share/biome/LICENSE-APACHE", "raw")]),
    dict(tool="Prettier", version="3.10.2", licence="MIT", needs=[NODE], npm=["prettier@3.10.2"],
         bin={"prettier": node_command("prettier/bin/prettier.cjs")}),
    dict(tool="ESLint", version="10.16.0", licence="MIT", needs=[NODE], npm=["eslint@10.16.0"],
         text={"own-modules.mjs": OWN_MODULES}, bin={"eslint": ESLINT}),
    dict(tool="typescript-eslint", version="8.75.0", licence="MIT", needs=[NODE], npm=["typescript-eslint@8.75.0", "eslint@10.16.0"],
         text={"own-modules.mjs": OWN_MODULES}, bin={"eslint": ESLINT}),
    dict(tool="TypeScript", version="7.0.2", licence="Apache-2.0", needs=[NODE], npm=["typescript@7.0.2"],
         adapt={"tsc": node_command("typescript/bin/tsc")}),
    # without a TypeScript that it can call, before 7, it passes over every .ts file and says nothing
    dict(tool="dependency-cruiser", version="18.9.1", licence="MIT", needs=[NODE], npm=["dependency-cruiser@18.9.1", "typescript@6.0.3"],
         bin={"depcruise": node_command("dependency-cruiser/bin/dependency-cruiser.mjs")}),
    dict(tool="Ruff", version="0.17.6", licence="MIT", parts=[
        part(GITHUB % ("astral-sh/ruff", "0.17.6", "ruff-x86_64-unknown-linux-musl.tar.gz"), "3c8d5a4264558df8b1587ce32409b658069b6a1ef5bfe4d279431eb1db62a183", "bin", strip=1),
        part(RAW % ("astral-sh/ruff", "0.17.6", "LICENSE"), None, "share/ruff/LICENSE", "raw")]),
    dict(tool="Black", version="26.12.0", licence="MIT", pip=["black==26.12.0"],
         bin={"black": python_command("import black; black.patched_main()")}),
    dict(tool="mypy", version="2.4.1", licence="MIT", pip=["mypy==2.4.1"],
         adapt={"mypy": python_command("from mypy.__main__ import console_entry; console_entry()")}),
    dict(tool="basedpyright", version="1.40.2", licence="MIT", needs=[NODE], npm=["basedpyright@1.40.2"],
         bin={"basedpyright": node_command("basedpyright/index.js")}),
    dict(tool="import-linter", version="2.17", licence="BSD-2-Clause", pip=["import-linter==2.17"],
         adapt={"lint-imports": python_command("from importlinter.cli import lint_imports_command; lint_imports_command()")}),
    dict(tool="rustfmt", version="1.100.1", licence="MIT OR Apache-2.0", needs=[RUST_KEY], parts=[
        rust("rustfmt", "rustfmt-preview", "26c96dbf9253c9be9c340233d91ca9e385095335fd8a97a2698373e188620461", "rustfmt")],
        bin={"rustfmt": rust_command("rustfmt/bin/rustfmt")}, adapt={"cargo-fmt": rust_command("rustfmt/bin/cargo-fmt")}),
    dict(tool="Clippy", version="1.100.1", licence="MIT OR Apache-2.0", needs=[RUST_KEY], parts=[
        rust("clippy", "clippy-preview", "b52b5e99cefde12a46f861c39f335a4fc441e5c56bddf1f4884536ebf29a6fd7", "clippy")],
        bin={"cargo-clippy": rust_command("clippy/bin/cargo-clippy"), "clippy-driver": rust_command("clippy/bin/clippy-driver")}),
    dict(tool="cargo-deny", version="0.22.3", licence="MIT OR Apache-2.0", needs=[RUST_KEY], parts=[
        part(GITHUB % ("EmbarkStudios/cargo-deny", "0.22.3", "cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz"), "f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c", "cargo-deny", strip=1)],
        adapt={"cargo-deny": "cargo-deny/cargo-deny"}),

    dict(tool="Vitest", version="5.1.2", licence="MIT", needs=[NODE], report=".vitest/json/output.json", npm=["vitest@5.1.2"],
         text={"own-modules.mjs": OWN_MODULES}, bin={"vitest": VITEST}),
    dict(tool="cargo-nextest", version="0.9.152", licence="MIT OR Apache-2.0", needs=[RUST_KEY], report="target/nextest/ci/junit.xml", parts=[
        part(GITHUB % ("nextest-rs/nextest", "cargo-nextest-0.9.152", "cargo-nextest-0.9.152-x86_64-unknown-linux-musl.tar.gz"), "521c5f790ed07ee69d0a88403d9d86a8c8ab27977f12fc73f22aa4e7e14a0f71", "cargo-nextest"),
        part(RAW % ("nextest-rs/nextest", "cargo-nextest-0.9.152", "LICENSE-MIT"), None, "share/cargo-nextest/LICENSE-MIT", "raw"),
        part(RAW % ("nextest-rs/nextest", "cargo-nextest-0.9.152", "LICENSE-APACHE"), None, "share/cargo-nextest/LICENSE-APACHE", "raw")],
        adapt={"cargo-nextest": "cargo-nextest/cargo-nextest"}),

    dict(tool="fast-check", version="4.11.0", licence="MIT", needs=[NODE], report=".vitest/json/output.json", npm=["vitest@5.1.2", "fast-check@4.11.0"],
         text={"own-modules.mjs": OWN_MODULES, "run.mjs": VITEST_RUN},
         bin={"vitest": SH + 'exec node --import "$d/own-modules.mjs" "$d/run.mjs" "$@"\n'}),

    dict(tool="deadcode", version="0.53.0", licence="BSD-3-Clause", needs=[GO], go=dict(package="golang.org/x/tools/cmd/deadcode", modules=[
        "golang.org/x/tools@v0.53.0", "golang.org/x/mod@v0.43.0", "golang.org/x/sync@v0.25.0", "golang.org/x/telemetry@v0.0.0-20261116191925-e77a43154acb", "golang.org/x/sys@v0.50.0"]),
        adapt={"deadcode": "deadcode/deadcode"}),
    dict(tool="knip", version="6.54.0", licence="ISC", needs=[NODE], npm=["knip@6.54.0"],
         adapt={"knip": node_command("knip/bin/knip.js")}),
    dict(tool="vulture", version="2.16", licence="MIT", pip=["vulture==2.16"],
         adapt={"vulture": python_command("from vulture.core import main; sys.exit(main())")}),
    dict(tool="cargo-shear", version="1.14.1", licence="MIT", needs=[RUST_KEY], parts=[
        part(GITHUB % ("Boshen/cargo-shear", "v1.14.1", "cargo-shear-x86_64-unknown-linux-musl.tar.gz"), "7b4cec5ec12e22717670721ace1edbd97a65cb9e08864466d292a3009bb85d1a", "cargo-shear"),
        part(RAW % ("Boshen/cargo-shear", "v1.14.1", "LICENSE"), None, "share/cargo-shear/LICENSE", "raw")],
        adapt={"cargo-shear": "cargo-shear/cargo-shear"}),
]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "template-tools"}), timeout=300) as answer:
        return answer.read()


def key(tool):
    return tool["tool"] + "@" + tool["version"]


def file_name(tool):
    # program_template_tool_pins.go templateTool.file
    return key(tool).lower().replace(" ", "-") + ".tar"


def allowed(licence):
    return any(all(name.split(" WITH ")[0].strip("() ") in LICENCES for name in choice.split(" AND ")) for choice in licence.split(" OR "))


# What lock found, by the file's address: a second tool with the same package doesn't ask again.
known = {}


def pinned(url, check=None):
    if url not in known:
        data = get(url)
        if check:
            check(data)
        known[url] = digest(data)
    return known[url]


def npm_parts(packages):
    """Every package that npm would install for linux x64, by npm's own resolution, held to the registry's integrity."""
    with tempfile.TemporaryDirectory() as folder:
        Path(folder, "package.json").write_text('{"name":"tool","version":"0.0.0","private":true}')
        subprocess.run(["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--save-exact", *packages],
                       cwd=folder, check=True, stdout=subprocess.DEVNULL)
        found = json.loads(Path(folder, "package-lock.json").read_text())["packages"]
    parts = []
    for path, row in sorted(found.items()):
        # the container is Debian's, so of two builds the one for glibc
        if not path or "linux" not in row.get("os", ["linux"]) or "x64" not in row.get("cpu", ["x64"]) or "glibc" not in row.get("libc", ["glibc"]):
            continue
        if row.get("cpu") == ["wasm32"] or path.endswith("-musl"):
            continue
        if not allowed(row["license"]):
            raise ValueError(f"{path} is under {row['license']}")
        algorithm, _, expected = row["integrity"].partition("-")

        def check(data):
            if base64.b64encode(hashlib.new(algorithm, data).digest()).decode() != expected:
                raise ValueError("the registry's integrity differs for " + row["resolved"])
        parts.append(part(row["resolved"], pinned(row["resolved"], check), path, strip=1))
    return parts


# Licence names as packages write them who give no SPDX expression.
PIP_LICENCES = {
    "MIT License": "MIT", "The MIT License (MIT)": "MIT", "BSD 2-Clause License": "BSD-2-Clause", "BSD License": "BSD-3-Clause",
    "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
}
# The container's distribution has it (enclave/image/container/packages): PSF-2.0 isn't in LICENCES.
PIP_FROM_DISTRIBUTION = {"typing_extensions"}


def pip_parts(packages):
    """The wheels that pip would install for Debian 13's Python 3.13."""
    platforms = ["manylinux_2_28_x86_64", "manylinux_2_17_x86_64", "manylinux2014_x86_64", "any"]
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder, "report.json")
        subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--dry-run", "--ignore-installed", "--only-binary", ":all:", "--python-version", "3.13",
                        "--implementation", "cp", "--abi", "cp313", "--abi", "abi3", "--abi", "none", *(f"--platform={name}" for name in platforms),
                        "--target", folder + "/none", "--report", str(report), *packages], check=True, stdout=subprocess.DEVNULL)
        found = json.loads(report.read_text())["install"]
    parts = []
    for row in sorted(found, key=lambda row: row["metadata"]["name"].lower()):
        metadata = row["metadata"]
        if metadata["name"] in PIP_FROM_DISTRIBUTION:
            continue
        written = [metadata.get("license_expression") or "", (metadata.get("license") or "").split("\n")[0].split("  ")[0].strip(),
                   *(name.split(" :: ")[-1] for name in metadata.get("classifier", []) if name.startswith("License"))]
        if not any(name and allowed(PIP_LICENCES.get(name, name)) for name in written):
            raise ValueError(f"{metadata['name']} is under {written}")
        parts.append(part(row["download_info"]["url"], row["download_info"]["archive_info"]["hashes"]["sha256"], "lib", "zip"))
    return parts


def go_files(modules):
    """The module files that a build reads, each held to Go's checksum database."""
    files = []
    for module in modules:
        path, _, version = module.partition("@")
        sums = dict(line.rsplit(" ", 1) for line in get(f"https://sum.golang.org/lookup/{module}").decode().splitlines() if " h1:" in line)

        def check_zip(data):
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                lines = "".join(f"{digest(archive.read(name))}  {name}\n" for name in sorted(archive.namelist()))
            if sums[f"{path} {version}"] != "h1:" + base64.b64encode(hashlib.sha256(lines.encode()).digest()).decode():
                raise ValueError("Go's checksum database differs for " + module)

        def check_mod(data):
            line = f"{digest(data)}  go.mod\n"
            if sums[f"{path} {version}/go.mod"] != "h1:" + base64.b64encode(hashlib.sha256(line.encode()).digest()).decode():
                raise ValueError("Go's checksum database differs for the go.mod of " + module)
        for suffix, check in (("info", None), ("mod", check_mod), ("zip", check_zip)):
            url = GO_PROXY % (path, version, suffix)
            files.append(part(url, pinned(url, check), f"{path}/@v/{version}.{suffix}", "raw"))
    return files


def lock():
    rows = []
    for tool in TOOLS:
        if not allowed(tool["licence"]):
            raise ValueError(f"{key(tool)} is under {tool['licence']}")
        row = {"tool": tool["tool"], "version": tool["version"]}
        row["parts"] = [dict(entry, sha256=entry.get("sha256") or pinned(entry["url"])) for entry in tool.get("parts", [])]
        row["parts"] += npm_parts(tool["npm"]) if "npm" in tool else pip_parts(tool["pip"]) if "pip" in tool else []
        if "go" in tool:
            row["modules"] = go_files(tool["go"]["modules"])
        rows.append(row)
        print(key(tool), len(row["parts"]), "files", file=sys.stderr)
    LOCK.write_text(json.dumps({"format": 1, "tools": rows}, indent=1) + "\n")


def locked():
    """TOOLS with their files as tools.lock has them."""
    rows = json.loads(LOCK.read_text())["tools"]
    if [key(row) for row in rows] != [key(tool) for tool in TOOLS]:
        raise ValueError("tools.lock is of other tools: run lock")
    return [{**tool, **row} for tool, row in zip(TOOLS, rows)]


def fetch(rows, files):
    files.mkdir(parents=True, exist_ok=True)
    for entry in [entry for row in rows for entry in row["parts"] + row.get("modules", [])]:
        path = files / entry["sha256"]
        if path.exists() and digest(path.read_bytes()) == entry["sha256"]:
            continue
        data = get(entry["url"])
        if digest(data) != entry["sha256"]:
            raise ValueError("not the locked file: " + entry["url"])
        path.with_suffix(".part").write_bytes(data)
        path.with_suffix(".part").rename(path)


def inside(name):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise ValueError("a path out of the archive: " + name)
    return path


class Tree:
    """A tool's files on their way into its tar. Nothing is written through a link."""

    def __init__(self, root):
        self.root = Path(root)

    def place(self, name):
        path = self.root / inside(str(name))
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.parent.resolve() != path.parent or path.is_symlink() or path.exists():
            raise ValueError(f"{name} is there twice or lies behind a link")
        return path

    def write(self, name, data, executable):
        path = self.place(name)
        path.write_bytes(data)
        path.chmod(0o755 if executable else 0o644)

    def link(self, name, target):
        where = os.path.normpath(PurePosixPath(name).parent / target)
        if target.startswith("/") or where.startswith(".."):
            raise ValueError(f"the link {name} leaves the tool")
        self.place(name).symlink_to(target)

    def add(self, entry, data):
        """One locked file, unpacked."""
        to, kind = PurePosixPath(entry["to"]), entry["kind"]
        if kind == "raw":
            return self.write(to, data, bool(entry.get("mode", 0) & 0o100))

        def target(name):
            name = name.removeprefix("./")
            if "only" in entry and not any(name == prefix or prefix.endswith("/") and name.startswith(prefix) for prefix in entry["only"]):
                return None
            if any(name.startswith(prefix) for prefix in entry.get("drop", [])):
                return None
            rest = inside(name).parts[entry.get("strip", 0):]
            return to.joinpath(*rest) if rest else None
        if kind == "zip":
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for member in archive.infolist():
                    if member.is_dir():
                        continue
                    if stat.S_IFMT(member.external_attr >> 16) not in (0, stat.S_IFREG):
                        raise ValueError("a wheel holds something else than a file: " + member.filename)
                    first, _, rest = member.filename.partition("/")
                    if first.endswith(".data"):
                        # of a wheel's other folders only the modules: pack writes the commands itself
                        scheme, _, rest = rest.partition("/")
                        if scheme not in ("purelib", "platlib"):
                            continue
                        self.write(to / inside(rest), archive.read(member), False)
                        continue
                    self.write(target(member.filename), archive.read(member), False)
            return
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            for member in archive:
                name = target(member.name) if member.name not in (".", "./") else None
                if name is None or member.isdir():
                    continue
                if member.issym():
                    self.link(name, member.linkname)
                elif member.isreg() or member.islnk():
                    self.write(name, archive.extractfile(member).read(), member.mode & 0o100)
                else:
                    raise ValueError("an archive holds something else than a file: " + member.name)

    def tar(self, path):
        def names(folder):
            for item in sorted(folder.iterdir(), key=lambda item: item.name.encode()):
                yield item
                if item.is_dir() and not item.is_symlink():
                    yield from names(item)
        with tarfile.open(path, "w", format=tarfile.GNU_FORMAT) as archive:
            for item in names(self.root):
                member = tarfile.TarInfo("./" + str(item.relative_to(self.root)))
                # the first second of 2000, as a template's own commit
                member.mtime = 946684800
                if item.is_symlink():
                    member.type, member.linkname, member.mode = tarfile.SYMTYPE, os.readlink(item), 0o777
                    archive.addfile(member)
                elif item.is_dir():
                    member.type, member.mode = tarfile.DIRTYPE, 0o755
                    archive.addfile(member)
                else:
                    member.size, member.mode = item.stat().st_size, 0o755 if item.stat().st_mode & 0o100 else 0o644
                    with item.open("rb") as contents:
                        archive.addfile(member, contents)


def compile_go(row, read, go, work):
    """A program its publisher gives as source alone, by the pinned Go from locked modules."""
    for entry in row["modules"]:
        path = work / "proxy" / inside(entry["to"])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(read(entry))
        # go asks which versions there are
        (path.parent / "list").write_text(path.stem + "\n")
    environment = {
        "PATH": f"{go}/bin:/usr/bin:/bin", "HOME": str(work / "home"), "TMPDIR": str(work), "GOPATH": str(work / "path"), "GOBIN": str(work / "bin"),
        "GOCACHE": str(work / "cache"), "GOPROXY": f"file://{work}/proxy", "GOSUMDB": "off", "GOTOOLCHAIN": "local", "GOTELEMETRY": "off",
        "GOFLAGS": "-trimpath -modcacherw", "GOENV": "off", "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "amd64", "GOAMD64": "v1",
    }
    (work / "home").mkdir()
    subprocess.run([f"{go}/bin/go", "install", "-ldflags=-s -w", f"{row['go']['package']}@{row['go']['modules'][0].partition('@')[2]}"], cwd=work, env=environment, check=True)
    return (work / "bin" / row["go"]["package"].rsplit("/", 1)[1]).read_bytes()


def pack(rows, files, out):
    out.mkdir(parents=True)

    def read(entry):
        data = (files / entry["sha256"]).read_bytes()
        if digest(data) != entry["sha256"]:
            raise ValueError("not the locked file: " + entry["url"])
        return data
    inventory, sums = [], []
    with tempfile.TemporaryDirectory(prefix="template-tools.") as name:
        work = Path(name).resolve()
        for number, row in enumerate(rows):
            tree = Tree(work / str(number))
            tree.root.mkdir()
            for entry in row["parts"]:
                tree.add(entry, read(entry))
            for path, text in row.get("text", {}).items():
                tree.write(path, text.encode(), False)
            if "go" in row:
                build = work / "go-build"
                build.mkdir()
                command = row["go"]["package"].rsplit("/", 1)[1]
                tree.write(f"{command}/{command}", compile_go(row, read, work / "0/go", build), True)
                for entry in row["modules"]:
                    if entry["url"].endswith(".zip"):
                        with zipfile.ZipFile(io.BytesIO(read(entry))) as archive:
                            licence = next(name for name in archive.namelist() if re.fullmatch(r"[^@]+@[^/]+/LICENSE", name))
                            tree.write(f"{command}/licenses/{licence.partition('@')[0]}/LICENSE", archive.read(licence), False)
            commands = {"bin/" + command: target for command, target in row.get("bin", {}).items()}
            if "adapt" in row:
                tree.write("adapt.py", (HERE / "adapt.py").read_bytes(), False)
                commands |= {"libexec/" + command: target for command, target in row["adapt"].items()}
                commands |= {"bin/" + command: adapted(command) for command in row["adapt"]}
            for command, target in commands.items():
                if target.startswith("#!"):
                    tree.write(command, target.encode(), True)
                else:
                    tree.link(command, "../" + target)
            path = out / file_name(row)
            tree.tar(path)
            if path.stat().st_size > MAX_BYTE_COUNT:
                raise ValueError(f"{path.name} has {path.stat().st_size} bytes, more than a check may lay down")
            found = digest(path.read_bytes())
            sums.append(f"{found}  {path.name}\n")
            inventory.append({name: value for name, value in dict(
                tool=row["tool"], version=row["version"], sha256=found, needs=row.get("needs"), report=row.get("report"), names=row.get("names")).items() if value})
            print(f"{path.stat().st_size >> 20:5} MiB  {path.name}", file=sys.stderr)
    (out / "tools.json").write_text(json.dumps({"format": 1, "platform": "linux/amd64", "tools": inventory}, indent=2) + "\n")
    (out / "tools.sha256").write_text("".join(sums))


def main(arguments):
    if arguments == ["lock"]:
        return lock()
    rows = locked()
    if len(arguments) == 2 and arguments[0] == "fetch":
        return fetch(rows, Path(arguments[1]))
    if len(arguments) == 3 and arguments[0] == "pack":
        return pack(rows, Path(arguments[1]).resolve(), Path(arguments[2]).resolve())
    raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
