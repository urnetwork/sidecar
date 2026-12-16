#!/usr/bin/env python3
"""Generate the bundled rg Unicode 17 tables from pinned public inputs."""

import argparse
from collections import defaultdict
import hashlib
from io import BytesIO
from pathlib import Path
import re
import tarfile
import tempfile
import zipfile


UNICODE_VERSION = "17.0.0"
UCD_SHA256 = "2066d1909b2ea93916ce092da1c0ee4808ea3ef8407c94b4f14f5b7eb263d28e"
REGEX_SYNTAX_SHA256 = "d6f6ff9a378485b298a5286656da665ba74413d36db0979633275d2e708145d4"
GO_TABLES_SHA256 = "ac0e5d5d1b58ed4b02d7cb4a0085bdefbdb4f7aae6fadddbc9477f8463da8bd8"
MAGIC = b"RGUC\x01"
OUTPUT = Path(__file__).resolve().parents[2] / "testdata/rg/unicode17.bin"

CATEGORY = "General_Category"
SCRIPT = "Script"
SCRIPT_EXTENSIONS = "Script_Extensions"
AGE = "Age"
BINARY = "Binary"

BREAK_FILES = {
    "Grapheme_Cluster_Break": ("grapheme_cluster_break", "auxiliary/GraphemeBreakProperty.txt"),
    "Sentence_Break": ("sentence_break", "auxiliary/SentenceBreakProperty.txt"),
    "Word_Break": ("word_break", "auxiliary/WordBreakProperty.txt"),
}


def checked_contents(path, expected):
    data = path.read_bytes()
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise ValueError(f"{path}: SHA-256 {actual}, expected {expected}")
    return data


def rust_tables(path):
    prefix = "regex-syntax-0.8.11/src/unicode_tables/"
    with tarfile.open(fileobj=BytesIO(checked_contents(path, REGEX_SYNTAX_SHA256))) as archive:
        return {
            Path(entry.name).stem: archive.extractfile(entry).read().decode()
            for entry in archive
            if entry.name.startswith(prefix) and entry.name.endswith(".rs")
        }


def rust_pairs(text):
    return re.findall(r'\(\s*"([^"]+)",\s*"([^"]+)",?\s*\)', text)


def rust_values(text):
    by_property = re.findall(r'\(\s*"([^"]+)",\s*&\[(.*?)\],\s*\)', text, re.DOTALL)
    return {family: dict(rust_pairs(rows)) for family, rows in by_property}


def rust_membership_names(text):
    table = text.split("pub const BY_NAME:", 1)[1].split("];", 1)[0]
    return set(re.findall(r'\(\s*"([^"]+)"\s*,', table))


def go_property_keys(text, variable):
    table = text.split(f"var {variable} = map[string]*RangeTable{{", 1)[1].split("\n}", 1)[0]
    return set(re.findall(r'"([^"]+)"', table))


def ucd_rows(archive, filename):
    for line in archive.read(filename).decode().splitlines():
        data = line.partition("#")[0].strip()
        if data:
            yield [field.strip() for field in data.split(";")]


def source_intervals(text):
    first, separator, last = text.partition("..")
    first = int(first, 16)
    last = int(last, 16) if separator else first
    if first < 0xD800:
        yield first, min(last, 0xD7FF)
    if 0xDFFF < last:
        yield max(first, 0xE000), last


def ucd_membership(archive, *filenames):
    by_value = defaultdict(list)
    for filename in filenames:
        for points, value, *_ in ucd_rows(archive, filename):
            by_value[value].extend(source_intervals(points))
    return by_value


def merged_ranges(ranges):
    merged = []
    for lo, hi in sorted(ranges):
        if merged and lo <= merged[-1][1] + 1:
            lo = merged[-1][0]
            hi = max(hi, merged.pop()[1])
        merged.append((lo, hi))
    return merged


def append_number(buffer, value):
    while value >= 128:
        buffer.append((value & 127) | 128)
        value >>= 7
    buffer.append(value)


def append_field(buffer, payload):
    append_number(buffer, len(payload))
    buffer.extend(payload)


def pack_ranges(intervals):
    ranges = merged_ranges(intervals)
    result = bytearray()
    append_number(result, len(ranges))
    next_position = 0
    for lo, hi in ranges:
        append_number(result, lo - next_position)
        append_number(result, hi - lo)
        next_position = hi + 1
    return result


def script_extensions(archive, supported_scripts):
    long_names = {
        short: long for family, short, long, *_ in ucd_rows(archive, "PropertyValueAliases.txt")
        if family == "sc"
    }
    overrides = []
    explicit = defaultdict(list)
    for points, scripts, *_ in ucd_rows(archive, "ScriptExtensions.txt"):
        intervals = list(source_intervals(points))
        overrides.extend(intervals)
        for short in scripts.split():
            explicit[long_names[short]].extend(intervals)
    groups = {name: pack_ranges(explicit[name]) for name in supported_scripts}
    groups[""] = pack_ranges(overrides)
    return groups


def memberships(rust, go, ucd, aliases):
    categories = rust_membership_names(rust["general_category"])
    scripts = rust_membership_names(rust["script"])
    script_extensions_names = rust_membership_names(rust["script_extension"])
    if scripts - go_property_keys(go, "Scripts") or script_extensions_names - scripts:
        raise ValueError("supported script has no Go Unicode table")
    go_categories = go_property_keys(go, "Categories")
    category_aliases = go.split("var CategoryAliases = map[string]string{", 1)[1].split("\n}", 1)[0]
    by_long_name = dict(re.findall(r'"([^"]+)"\s*:\s*"([^"]+)"', category_aliases))
    if any(by_long_name.get(name, name) not in go_categories for name in categories):
        raise ValueError("supported category has no Go Unicode table")

    binary_names = rust_membership_names(rust["property_bool"]) & set(aliases.values())
    go_binary = go_property_keys(go, "Properties") | {"Alphabetic", "Lowercase", "Uppercase"}
    binary_data = ucd_membership(
        ucd, "PropList.txt", "DerivedCoreProperties.txt",
        "emoji/emoji-data.txt", "extracted/DerivedBinaryProperties.txt",
    )
    age_names = rust_membership_names(rust["age"])
    age_order = sorted(age_names, key=lambda age: [int(part) for part in age[1:].split("_")])
    age_data = ucd_membership(ucd, "DerivedAge.txt")
    result = {
        CATEGORY: {name: b"" for name in categories | {"Any", "ASCII", "Assigned"}},
        SCRIPT: {name: b"" for name in scripts},
        SCRIPT_EXTENSIONS: script_extensions(ucd, script_extensions_names),
        AGE: {name: pack_ranges(age_data[name[1:].replace("_", ".")]) for name in age_names},
        BINARY: {name: b"" if name in go_binary else pack_ranges(binary_data[name]) for name in binary_names},
    }
    if any(not binary_data[name] for name in binary_names - go_binary):
        raise ValueError("supported binary property has no Unicode 17 data")
    if any(not age_data[name[1:].replace("_", ".")] for name in age_names):
        raise ValueError("supported Age has no Unicode 17 data")
    for property_name, (table, filename) in BREAK_FILES.items():
        values = rust_membership_names(rust[table])
        by_value = ucd_membership(ucd, filename)
        if values - by_value.keys():
            raise ValueError(f"supported {property_name} value has no Unicode 17 data")
        result[property_name] = {name: pack_ranges(by_value[name]) for name in values}
    return result, age_order


def encode_catalog(aliases, values, classes, age_order):
    # Intern the canonical strings reused by multiple aliases and families.
    strings = set(aliases) | set(aliases.values()) | set(values) | set(classes)
    for named_values in values.values():
        strings.update(named_values)
        strings.update(named_values.values())
    for members in classes.values():
        strings.update(members)
    pool = sorted(strings)
    indices = {name: index for index, name in enumerate(pool)}

    output = bytearray(MAGIC)
    append_field(output, UNICODE_VERSION.encode())
    append_number(output, len(pool))
    for name in pool:
        append_field(output, name.encode())

    def append_name(name):
        append_number(output, indices[name])

    def append_aliases(mapping):
        append_number(output, len(mapping))
        for alias, name in sorted(mapping.items()):
            append_name(alias)
            append_name(name)

    append_aliases(aliases)
    append_number(output, len(values))
    for property_name, named_values in sorted(values.items()):
        append_name(property_name)
        append_aliases(named_values)
    append_number(output, len(classes))
    for property_name, members in sorted(classes.items()):
        append_name(property_name)
        append_number(output, len(members))
        for name, packed_ranges in sorted(members.items()):
            append_name(name)
            append_field(output, packed_ranges)
    append_number(output, len(age_order))
    for age in age_order:
        append_name(age)
    return output


def generate(args):
    rust = rust_tables(args.regex_syntax)
    go = checked_contents(args.go_tables, GO_TABLES_SHA256).decode()
    if f'const Version = "{UNICODE_VERSION}"' not in go:
        raise ValueError("Go Unicode tables do not match the pinned version")
    aliases = dict(rust_pairs(rust["property_names"]))
    values = rust_values(rust["property_values"])
    if len(aliases) != 271 or values.keys() != {CATEGORY, SCRIPT, SCRIPT_EXTENSIONS, AGE, *BREAK_FILES}:
        raise ValueError("unexpected Unicode property grammar")
    with zipfile.ZipFile(BytesIO(checked_contents(args.ucd, UCD_SHA256))) as ucd:
        classes, age_order = memberships(rust, go, ucd, aliases)
    return encode_catalog(aliases, values, classes, age_order)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ucd", type=Path, required=True, help="official Unicode 17.0.0 UCD.zip")
    parser.add_argument("--regex-syntax", type=Path, required=True, help="locked regex-syntax-0.8.11.crate")
    parser.add_argument("--go-tables", type=Path, required=True, help="Go 1.27.4 src/unicode/tables.go")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--check", action="store_true", help="compare against the existing catalog")
    args = parser.parse_args()
    try:
        generated = generate(args)
        if args.check:
            if args.output.read_bytes() != generated:
                raise ValueError(f"{args.output}: generated data differs")
        else:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=args.output.parent, delete=False) as file:
                temporary = Path(file.name)
                try:
                    file.write(generated)
                    file.close()
                    temporary.chmod(0o644)
                    temporary.replace(args.output)
                finally:
                    temporary.unlink(missing_ok=True)
    except (OSError, ValueError) as err:
        parser.exit(1, f"{err}\n")
    print(f"{args.output}: {len(generated)} bytes, SHA-256 {hashlib.sha256(generated).hexdigest()}")


if __name__ == "__main__":
    main()
