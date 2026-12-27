#!/usr/bin/env python3
"""Writes what a release needs of the safety classifier's files: the version of them that the api serves out of config, and
the pins that each build carries.

    python3 -I make_release.py <plan.json> <files> <sidecar> <config>

plan.json names the version (config's all/models/<version>), the release, each model with its threshold and switch, as the
bench measured them (safety_bench_release_test.go), the runtimes by platform and the table, each file with its publisher's
address. <files> holds the files by their names in the plan. It writes

    <config>/all/models/<version>/       every file, its <name>.index.json, manifest.json, and LICENSE from <files>
    <sidecar>/safety_manifest.json       the pins
    <sidecar>/safety_manifest_index/     each file's index, so that a download starts without asking for it
    <sidecar>/infer_manifest_released.json   the files, added: the api names those that its config lacks

A file that lies in config already must be the same one. Nothing in it depends on when or where it runs.
"""
import hashlib
import json
import pathlib
import shutil
import sys

CHUNK = 16 * 1024 * 1024


def fail(why):
    sys.exit("make_release: " + why)


def index_of(path):
    whole, chunks, size = hashlib.sha256(), [], 0
    with open(path, "rb") as file:
        while chunk := file.read(CHUNK):
            whole.update(chunk)
            chunks.append(hashlib.sha256(chunk).hexdigest())
            size += len(chunk)
    # RFC 8785, as infer_model_index.go writes it
    data = json.dumps({"byte_count": size, "chunk_byte_count": CHUNK, "chunks": chunks, "sha256": whole.hexdigest(), "version": 1},
                      sort_keys=True, separators=(",", ":")).encode()
    return size, whole.hexdigest(), data


def main():
    plan_path, files, sidecar, config = map(pathlib.Path, sys.argv[1:5])
    plan = json.loads(plan_path.read_text())
    version = config / "all" / "models" / plan["version"]
    version.mkdir(parents=True, exist_ok=True)
    released_path = sidecar / "infer_manifest_released.json"
    released = json.loads(released_path.read_text())
    entries, pins = [], {}
    indexes = sidecar / "safety_manifest_index"
    indexes.mkdir(exist_ok=True)
    for old in indexes.iterdir():
        old.unlink()

    def pin(file):
        name = file["name"]
        if name in pins:
            return pins[name]
        size, digest, index = index_of(files / name)
        index_digest = hashlib.sha256(index).hexdigest()
        placed = version / name
        if placed.exists():
            if index_of(placed)[1] != digest:
                fail(name + " in config is another file")
        else:
            shutil.copyfile(files / name, placed)
        (version / (name + ".index.json")).write_bytes(index)
        (indexes / (digest + ".json")).write_bytes(index)
        entry = {"name": name, "bytes": size, "sha256": digest, "index_sha256": index_digest, "license": file["license"], "source_url": file["url"]}
        entries.append(entry)
        if all(held["sha256"] != digest for held in released):
            released.append({"byte_count": size, "index_sha256": index_digest, "name": name, "sha256": digest})
        pins[name] = {"name": name, "url": file["url"], "byte_count": size, "sha256": digest, "index_sha256": index_digest}
        return pins[name]

    manifest = {
        "version": 1,
        "release": plan["release"],
        "confusables": pin(plan["confusables"]),
        "runtimes": [{**{key: runtime[key] for key in ("platform", "version", "api_version")}, "library": pin(runtime["library"])}
                     for runtime in plan["runtimes"]],
        "models": [{**{key: model[key] for key in ("name", "publisher", "license", "device_classes", "memory_min_byte_count",
                                                   "threshold_basis_points", "auto")},
                    "model": pin(model["model"]), "vocabulary": pin(model["vocabulary"])} for model in plan["models"]],
    }
    (sidecar / "safety_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    (version / "manifest.json").write_text(json.dumps({"files": entries}, indent=2) + "\n")
    shutil.copyfile(files / "LICENSE", version / "LICENSE")
    lines = ",\n".join("  " + json.dumps(entry, sort_keys=True, separators=(",", ":")) for entry in released)
    released_path.write_text("[\n" + lines + "\n]\n")


main()
