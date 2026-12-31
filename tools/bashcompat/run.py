# Runs the cases it reads and writes what real bash and the real commands did (tools/bashcompat). Each case starts from the
# same tree. It ends as the case does, or after ten seconds.
import base64, hashlib, json, os, shutil, subprocess, sys

ROOTS = ("/evs", "/tmp")
KEPT = "/kept"


def text(data):
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return "base64:" + base64.b64encode(data).decode("ascii")


def snapshot():
    """Every name below the roots, with what it is: a folder, a link and where to, or a file's digest."""
    found = {}
    for root in ROOTS:
        for folder, folders, files in os.walk(root):
            for name in folders + files:
                path = os.path.join(folder, name)
                if os.path.islink(path):
                    found[path] = "link " + os.readlink(path)
                elif os.path.isdir(path):
                    found[path] = "folder"
                elif os.path.isfile(path):
                    with open(path, "rb") as file:
                        found[path] = "file " + hashlib.sha256(file.read()).hexdigest()[:16]
                else:
                    found[path] = "other"
    return found


def changes(before, after):
    lines = []
    for path in sorted(set(before) | set(after)):
        if before.get(path) != after.get(path):
            lines.append((after.get(path) or "gone") + " " + path)
    return lines


def run(script, seconds, user):
    # a locale of bytes, UTC and nothing of this container's own environment
    environment = {"HOME": "/tmp", "PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}
    options = {"user": 1000, "group": 1000, "extra_groups": []} if user else {}
    try:
        done = subprocess.run(["bash", "-c", script, "bash"], cwd="/evs/plum" if user else "/", env=environment, stdin=subprocess.DEVNULL, capture_output=True, timeout=seconds, **options)
    except subprocess.TimeoutExpired:
        return b"", b"the case took too long\n", 124
    # a signal that ended it has a number below 0 here, and one above 128 for a shell
    return done.stdout, done.stderr, done.returncode if 0 <= done.returncode else 128 - done.returncode


def empty():
    for root in ROOTS:
        for name in os.listdir(root):
            path = os.path.join(root, name)
            shutil.rmtree(path) if os.path.isdir(path) and not os.path.islink(path) else os.remove(path)


def main():
    asked = json.load(sys.stdin)
    os.umask(0o022)
    os.makedirs("/evs", exist_ok=True)
    empty()
    out, err, status = run(asked["tree"], 60, False)
    if status or out or err:
        sys.exit("the tree: %d %r %r" % (status, out, err))
    # a repository of keys, whose name is there and nothing else of it
    os.makedirs("/evs/keys")
    subprocess.run("chown -R user:user /evs/plum /evs/lamps /tmp/work && chmod 700 /evs/keys && chmod 1777 /tmp && mkdir %s && cp -a /evs /tmp %s/" % (KEPT, KEPT), shell=True, check=True)
    before = snapshot()
    answers = []
    for script in asked["scripts"]:
        empty()
        subprocess.run(["cp", "-a", KEPT + "/evs", KEPT + "/tmp", "/"], check=True)
        out, err, status = run(script, 10, True)
        subprocess.run(["pkill", "-9", "-u", "1000"], check=False, stderr=subprocess.DEVNULL)
        answers.append({"stdout": text(out), "stderr": text(err), "status": status % 256, "changes": changes(before, snapshot())})
    json.dump({"tree": sorted(kind + " " + path for path, kind in before.items()), "answers": answers}, sys.stdout)


main()
