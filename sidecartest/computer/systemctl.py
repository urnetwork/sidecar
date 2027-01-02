#!/usr/bin/python3 -I
"""The person's systemd on a test's computer (package computer): systemctl --user and loginctl, over the unit files in
~/.config/systemd/user, as much of them as ur's units use. A started service has a keeper, a process of its own that
holds its sockets and its lock, starts it, and starts it again after a failure where Restart= says so."""
import fcntl, os, shlex, signal, socket, sys

FOLDER = os.path.expanduser(os.path.join(os.environ.get("XDG_CONFIG_HOME") or "~/.config", "systemd/user"))
STATE = os.path.join(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}", "units")
# The computer's own variables, which systemd has from its start and gives each unit (its 99-environment.conf).
VARIABLES = "/etc/environment"


def fail(words, status=1):
    print(f"{os.path.basename(sys.argv[0])}: {words}", file=sys.stderr)
    sys.exit(status)


def named(unit):
    return unit if unit.endswith((".service", ".socket")) else unit + ".service"


def read(unit):
    """The unit's lines as (key, value), or a failure where there is none, as systemd's is."""
    path = os.path.join(FOLDER, unit)
    if not os.path.exists(path):
        fail(f"Unit {unit} not found.", 5)
    with open(path) as file:
        lines = [line.strip() for line in file]
    return [tuple(part.strip() for part in line.split("=", 1)) for line in lines if "=" in line and line[0] not in "#;["]


def state(unit, kind):
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    return os.path.join(STATE, f"{unit}.{kind}")


def lock(unit, wait):
    """The unit's lock, which its keeper holds while it is active; None where it is held and wait is not set."""
    held = open(state(unit, "lock"), "a+")
    try:
        fcntl.flock(held, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        return held
    except BlockingIOError:
        held.close()
        return None


def active(unit):
    if unit.endswith(".socket"):
        return os.path.exists(state(unit, "listening"))
    held = lock(unit, False)
    if held:
        held.close()
    return held is None


def variables():
    """What the computer's own file of variables says, nothing where there is none."""
    if not os.path.exists(VARIABLES):
        return {}
    with open(VARIABLES) as file:
        pairs = [line.strip().split("=", 1) for line in file if "=" in line and line.strip()[0] != "#"]
    return {key: " ".join(shlex.split(value)) for key, value in pairs}


def listen(unit):
    """The sockets a socket unit holds, bound here for its service."""
    pairs = read(unit)
    sockets = []
    for key, value in pairs:
        if key != "ListenStream":
            continue
        host, port = value.rsplit(":", 1)
        family = socket.AF_INET6 if host.startswith("[") else socket.AF_INET
        bound = socket.socket(family, socket.SOCK_STREAM)
        bound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            bound.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        bound.bind((host.strip("[]"), int(port)))
        bound.listen()
        sockets.append(bound)
    return sockets, dict(pairs).get("FileDescriptorName", unit)


def keep(unit, held, ready):
    """The service's keeper: runs it until it ends well or is stopped."""
    os.setsid()
    pairs = read(unit)
    values = dict(pairs)
    command = shlex.split(values.get("ExecStart", ""))
    environment = dict(os.environ) | variables()
    for key, value in pairs:
        if key == "Environment":
            environment.update(pair.split("=", 1) for pair in shlex.split(value))
    sockets, label = [], ""
    socket_unit = unit.removesuffix(".service") + ".socket"
    if active(socket_unit):
        sockets, label = listen(socket_unit)
    log = os.open(state(unit, "log"), os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
    null = os.open(os.devnull, os.O_RDONLY)
    child = 0
    stopping = False

    def stop(number, frame):
        nonlocal stopping
        stopping = True
        if child:
            os.kill(child, signal.SIGTERM)

    signal.signal(signal.SIGTERM, stop)
    with open(state(unit, "keeper"), "w") as file:
        file.write(str(os.getpid()))
    while not stopping:
        signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGTERM])
        child = os.fork()
        if child == 0:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            signal.pthread_sigmask(signal.SIG_UNBLOCK, [signal.SIGTERM])
            os.setsid()
            for number, file in enumerate((null, log, log)):
                os.dup2(file, number)
            if sockets:
                copies = [fcntl.fcntl(bound.fileno(), fcntl.F_DUPFD, 100) for bound in sockets]
                for number, copy in enumerate(copies):
                    os.dup2(copy, 3 + number)
                environment.update(LISTEN_PID=str(os.getpid()), LISTEN_FDS=str(len(sockets)), LISTEN_FDNAMES=":".join([label] * len(sockets)))
            try:
                os.closerange(3 + len(sockets), 1024)
                os.execve(command[0], command, environment)
            except OSError as error:
                os.write(2, f"{command[0]}: {error}\n".encode())
                os._exit(203)
        with open(state(unit, "pid"), "w") as file:
            file.write(str(child))
        signal.pthread_sigmask(signal.SIG_UNBLOCK, [signal.SIGTERM])
        if ready is not None:
            os.write(ready, b"1")
            os.close(ready)
            ready = None
        while True:
            try:
                _, status = os.waitpid(child, 0)
                break
            except InterruptedError:
                continue
        child = 0
        restart = values.get("Restart", "no")
        if restart != "always" and (restart != "on-failure" or status == 0):
            break
    for kind in ("pid", "keeper"):
        os.unlink(state(unit, kind))
    os._exit(0)


def start(unit):
    if active(unit):
        return
    if unit.endswith(".socket"):
        # bound once here, so a port that is taken fails as systemd's start does; the service's keeper holds them after
        try:
            for bound in listen(unit)[0]:
                bound.close()
        except OSError as error:
            fail(f"Job for {unit} failed: {error}")
        open(state(unit, "listening"), "w").close()
        return
    read(unit)
    held = lock(unit, True)
    started, ready = os.pipe()
    if os.fork() == 0:
        os.close(started)
        for number in range(3):
            os.dup2(os.open(os.devnull, os.O_RDWR), number)
        # the caller's own end is another's
        if os.fork() != 0:
            os._exit(0)
        keep(unit, held, ready)
    os.wait()
    os.close(ready)
    held.close()
    if os.read(started, 1) != b"1":
        fail(f"Job for {unit} failed.")


def stop(unit):
    if unit.endswith(".socket"):
        if active(unit):
            os.unlink(state(unit, "listening"))
        return
    if not active(unit):
        return
    try:
        with open(state(unit, "keeper")) as file:
            os.kill(int(file.read()), signal.SIGTERM)
    except (FileNotFoundError, ProcessLookupError, ValueError):
        pass
    lock(unit, True).close()


def wants(unit):
    target = dict(read(unit)).get("WantedBy")
    return target and os.path.join(FOLDER, target + ".wants", unit)


def login(arguments):
    words = [word for word in arguments if not word.startswith("-")]
    linger = state("login", "linger")
    if words[:1] == ["enable-linger"]:
        open(linger, "w").close()
    elif words[:1] == ["disable-linger"]:
        if os.path.exists(linger):
            os.unlink(linger)
    elif words[:1] == ["show-user"]:
        print("Linger=" + ("yes" if os.path.exists(linger) else "no"))
    else:
        fail(f"this computer's loginctl has no {' '.join(arguments)}")


def main():
    arguments = sys.argv[1:]
    if os.path.basename(sys.argv[0]) == "loginctl":
        return login(arguments)
    options = {word for word in arguments if word.startswith("-")}
    words = [word for word in arguments if not word.startswith("-")]
    if "--user" not in options:
        fail("this computer has the person's units alone: --user")
    if options - {"--user", "--now", "--no-block", "--quiet", "-q", "--no-pager"} or not words:
        fail(f"this computer's systemctl has no {' '.join(arguments)}")
    if os.getuid() == 0:
        fail("Failed to connect to user scope bus via local transport: $DBUS_SESSION_BUS_ADDRESS and $XDG_RUNTIME_DIR not defined")
    if "--no-block" in options and os.fork() != 0:
        return
    if "--no-block" in options:
        os.setsid()
        # systemd does the job itself, so nobody who reads what systemctl says waits for the job's end: a daemon that has
        # its own unit restarted would wait for itself
        for number in range(3):
            os.dup2(os.open(os.devnull, os.O_RDWR), number)
    command, units = words[0], [named(unit) for unit in words[1:]]
    if command == "daemon-reload":
        return
    status = 0
    for unit in units:
        if command == "enable":
            link = wants(unit)
            if link and not os.path.islink(link):
                os.makedirs(os.path.dirname(link), exist_ok=True)
                os.symlink(os.path.join(FOLDER, unit), link)
                print(f"Created symlink '{link}' -> '{os.path.join(FOLDER, unit)}'.", file=sys.stderr)
            if "--now" in options:
                start(unit)
        elif command == "disable":
            if not os.path.exists(os.path.join(FOLDER, unit)):
                print(f"Failed to disable unit: Unit {unit} does not exist", file=sys.stderr)
                status = 1
                continue
            link = wants(unit)
            if link and os.path.islink(link):
                os.unlink(link)
            if "--now" in options:
                stop(unit)
        elif command == "start":
            start(unit)
        elif command == "stop":
            stop(unit)
        elif command in ("restart", "try-restart"):
            if command == "restart" or active(unit):
                stop(unit)
                start(unit)
        elif command == "is-active":
            on = active(unit)
            if not options & {"--quiet", "-q"}:
                print("active" if on else "inactive")
            status = status if on else 3
        elif command == "is-enabled":
            link = os.path.exists(os.path.join(FOLDER, unit)) and wants(unit)
            on = bool(link) and os.path.islink(link)
            if not options & {"--quiet", "-q"}:
                print("enabled" if on else "disabled")
            status = status if on else 1
        else:
            fail(f"this computer's systemctl has no {command}")
    sys.exit(status)


main()
