//go:build !ios_extension && !sidecar_http

// The room one measured agent works in (DESIGN-COMPUTE §31.14.1, §41.19): a directory of a template's checkout in the
// agents' container, laid from a snapshot of its task's base commit. Every command of the agent's enters it anew:
//
//	network   a namespace with a loopback alone, so nothing leaves it: no remote, no host, no registry
//	files     the container's other work, homes, sockets and shared memory are covered, and of this checkout the room and
//	          the pinned tools alone are there, so no other run's work and no later version of the repository can be read.
//	          Only the room itself is kept: the system's own files are read-only and the rest goes with the command, so a
//	          run leaves nothing for another one to find
//	user      an id no account of the container has, no capability and no way to gain one, so it can't undo either
//	ends      with the command, whatever it left behind
//
// The container's list of processes stays readable where its kernel lets a room mount none of its own. The hidden tests
// are never in it: no check runs while an agent works.
//
// The tree has no .git, so there is no remote and no later history to begin with. The container's own programs make
// the room. Before an agent starts, a probe of it says what it holds, and a room that isn't all of the above is refused.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Makes the room and becomes its user: the work directory, the checkout's own, the room's name there, the user id and
// then the command. What is kept is held aside under /run while the rest is covered. The root comes last, since a folder
// that anyone may write to, wherever an image has one, would carry one run's words to the next.
const templateRoomScript = `set -e
work=$1 root=$2 room=$3 user=$4
shift 4
mount -t tmpfs -o mode=0755,nosuid,nodev ur /run
for kept in bin tools "$room"; do
	mkdir -p "/run/ur-room/$kept"
	mount --bind "$root/$kept" "/run/ur-room/$kept"
done
for hidden in /root /home /srv /mnt /media /workspace; do
	[ ! -d "$hidden" ] || mount -t tmpfs -o mode=0755,nosuid,nodev ur "$hidden"
done
for hidden in /tmp /var/tmp /dev/shm /dev/mqueue "$work"; do
	[ ! -d "$hidden" ] || mount -t tmpfs -o mode=1777,nosuid,nodev ur "$hidden"
done
for kept in bin tools "$room"; do
	mkdir -p "$root/$kept"
	mount --move "/run/ur-room/$kept" "$root/$kept"
done
mount -t proc ur /proc 2>/dev/null || :
ip link set lo up 2>/dev/null || :
mount -o remount,bind,ro /
cd "$root/$room/tree"
exec setpriv --reuid "$user" --regid "$user" --clear-groups --inh-caps=-all --bounding-set=-all --no-new-privs -- "$@"`

// What a room says of itself: its user, its network's names, its routes, what it sees of the checkout and of the work
// directory, what others left where all may write, whether the system's files are read-only, and its privileges.
const templateRoomProbe = `id -u
sed -n 's/^ *\([^ :]*\):.*/\1/p' /proc/net/dev | grep -v -x -e sit0 -e tunl0 -e ip6tnl0 -e gre0 -e gretap0 -e erspan0 -e ip_vti0 -e ip6_vti0 -e ip6gre0
sed 1d /proc/net/route
echo --
ls -A "$1"
echo --
ls -A "$2"
echo --
for open in /dev/shm /dev/mqueue; do [ ! -d "$open" ] || ls -A "$open"; done
sed -n 's/^[0-9]* [0-9]* [^ ]* [^ ]* \/ \(r[ow]\).*/\1/p' /proc/self/mountinfo | tail -n 1
echo --
sed -n 's/^\(CapPrm\|CapEff\|CapBnd\|NoNewPrivs\):[[:space:]]*//p' /proc/self/status`

// One room. Its agent's commands may run together; everything else of it has one caller at a time, whatever is done with
// other rooms meanwhile.
type programTemplateRoom struct {
	guest Id
	// The checkout's directory in the container, the room's name in it, and the directory both are in.
	root, name, work string
	userId           int
	env              []string
}

// The folder of the room's tree, as the container names it.
func (self *programTemplateRoom) folder() string {
	return path.Join(self.root, self.name, "tree")
}

// The command that runs argv in the room, for the container's root.
func (self *programTemplateRoom) argv(argv []string) []string {
	return append([]string{"unshare", "--net", "--mount", "--pid", "--ipc", "--fork", "--kill-child", "--propagation", "private", "--",
		"sh", "-c", templateRoomScript, "sh", self.work, self.root, self.name, strconv.Itoa(self.userId)}, argv...)
}

// The room a call's commands run in, nil for every agent but a measured one.
func (self *HarnessCall) measuredRoom() *programTemplateRoom {
	if self == nil || self.agent == nil || self.agent.template == nil {
		return nil
	}
	return self.agent.template.room
}

// What the probe answers in a room that is one.
func (self *programTemplateRoom) sealed() string {
	names := []string{"bin", "tools", self.name}
	slices.Sort(names)
	none := strings.Repeat("0", 16) + "\n"
	return strconv.Itoa(self.userId) + "\nlo\n--\n" + strings.Join(names, "\n") + "\n--\n" + path.Base(self.root) + "\n--\nro\n--\n" + none + none + none + "1\n"
}

// Refuses a room that a run could reach anything from.
func (self *programTemplateSandbox) proveRoom(ctx context.Context, room *programTemplateRoom) error {
	outcome, err := self.exec(ctx, &programTemplateCommand{room: room, argv: []string{"sh", "-c", templateRoomProbe, "sh", room.root, room.work}, limit: self.settings.TemplateOutputMaxByteCount})
	if err != nil {
		return err
	}
	if outcome.exitCode != 0 || outcome.stdout != room.sealed() {
		return templateRefusal(nil, "The agents' enclave can't hold an agent without a network, so nothing was measured.")
	}
	return nil
}

// The home every room gets a copy of, under the checkout's directory.
const templateRoomSeed = "seed"

// Takes the rooms' home once, before the first of them: the checkout's own as the tasks' proof left it, which holds the
// dependencies that the suites fetched. What an agent's work writes into the checkout's home while it is graded reaches
// no later room, and what the suites built of the merged commits goes, since it holds the changes agents are measured on.
func (self *programTemplateSandbox) seedRooms(ctx context.Context) error {
	self.roomLock.Lock()
	defer self.roomLock.Unlock()
	if self.seeded {
		return nil
	}
	// one that a stopped call left half made goes first
	if err := self.remove(ctx, templateRoomSeed); err != nil {
		return err
	}
	seed := path.Join(self.root, templateRoomSeed)
	if _, err := self.must(ctx, &programTemplateCommand{argv: []string{"cp", "-R", "-p", "--", path.Join(self.root, "home"), seed}}); err != nil {
		return err
	}
	built := []string{"rm", "-rf", "--"}
	for _, name := range self.settings.templateEval().RoomHomeLeftOut {
		if !templatePath(name) {
			return ErrProgramInvalid
		}
		built = append(built, path.Join(seed, name))
	}
	if _, err := self.must(ctx, &programTemplateCommand{argv: built}); err != nil {
		return err
	}
	self.seeded = true
	return nil
}

// Lays a snapshot in a room of its own, with the dependencies the suites already fetched in its home, and proves it.
// Rooms may be opened at the same time.
func (self *programTemplateSandbox) openRoom(ctx context.Context, guest Id, slot int, tree map[string]string, modes *programTemplateTree, env map[string]string) (*programTemplateRoom, error) {
	first := self.settings.templateEval().RoomUserId
	if first <= 0 || slot < 0 || guest == (Id{}) {
		return nil, ErrProgramTemplateUnavailable
	}
	number, err := func() (int, error) {
		self.roomLock.Lock()
		defer self.roomLock.Unlock()
		self.rooms++
		return self.rooms, self.make(ctx)
	}()
	if err != nil {
		return nil, err
	}
	if err := self.seedRooms(ctx); err != nil {
		return nil, err
	}
	room := &programTemplateRoom{guest: guest, root: self.root, work: path.Clean(self.settings.TemplateWorkDirectory), name: fmt.Sprintf("room-%d", number), userId: first + slot}
	home, temporary := path.Join(room.root, room.name, "home"), path.Join(room.root, room.name, "tmp")
	room.env = []string{"PATH=" + path.Join(self.root, "bin") + ":" + self.searchPath, "HOME=" + home, "TMPDIR=" + temporary}
	for _, name := range slices.Sorted(maps.Keys(env)) {
		room.env = append(room.env, name+"="+env[name])
	}
	for _, argv := range [][]string{
		{"mkdir", "-m", "700", "--", path.Join(self.root, room.name), temporary},
		{"cp", "-R", "-p", "--", path.Join(self.root, templateRoomSeed), home},
	} {
		if _, err := self.must(ctx, &programTemplateCommand{argv: argv}); err != nil {
			return nil, err
		}
	}
	if err := self.writeTree(ctx, path.Join(room.name, "tree"), tree, modes); err != nil {
		return nil, err
	}
	for _, argv := range [][]string{
		{"chown", "-R", "-P", strconv.Itoa(room.userId) + ":" + strconv.Itoa(room.userId), path.Join(self.root, room.name)},
		// the checkout's directory lets only root in, so this opens the tools to the room alone
		{"chmod", "-R", "go+rX", path.Join(self.root, "bin"), path.Join(self.root, "tools")},
	} {
		if _, err := self.must(ctx, &programTemplateCommand{argv: argv}); err != nil {
			return nil, err
		}
	}
	if err := self.proveRoom(ctx, room); err != nil {
		return nil, err
	}
	return room, nil
}

// Puts one file into a room's tree, or takes it away, as the room's own user, so a link in the tree leads nowhere.
func (self *programTemplateSandbox) writeRoom(ctx context.Context, room *programTemplateRoom, file, text string, stands bool) error {
	if !templatePath(file) {
		return ErrProgramInvalid
	}
	command := &programTemplateCommand{room: room, argv: []string{"rm", "-f", "--", file}}
	if stands {
		command.argv = []string{"sh", "-c", `rm -f -- "$1" && mkdir -p -- "$(dirname -- "$1")" && cat > "$1"`, "sh", file}
		command.stdin = strings.NewReader(text)
	}
	_, err := self.must(ctx, command)
	return err
}

// Runs one command line in a room, as a measured agent's own would run, with its errors among its output. What it leaves
// running ends with it, since the room's processes do.
func (self *programTemplateSandbox) runRoom(ctx context.Context, room *programTemplateRoom, command string) (output string, exit int, timedOut bool, err error) {
	limited, cancel := context.WithTimeout(ctx, self.settings.templateEval().DraftCommandTimeout)
	defer cancel()
	outcome, err := self.exec(limited, &programTemplateCommand{room: room, argv: []string{"sh", "-c", `exec "$@" 2>&1`, "sh", "bash", "-c", command}, limit: self.settings.TemplateOutputMaxByteCount})
	if err != nil && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, errHarnessEnclaveProcessIncomplete) {
		return "", 0, true, nil
	}
	if err != nil {
		return "", 0, false, err
	}
	return outcome.stdout, outcome.exitCode, false, nil
}

// The tree a room's agent left, and the room gone with all it holds.
func (self *programTemplateSandbox) closeRoom(ctx context.Context, room *programTemplateRoom) (map[string]string, error) {
	tree, err := self.readTree(ctx, path.Join(room.name, "tree"))
	if removeErr := self.remove(ctx, room.name); err == nil {
		err = removeErr
	}
	return tree, err
}
