//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The product's own rooms (DESIGN-COMPUTE §41.19), on a kernel that makes them. They need the root of a container that
// may make namespaces, so local/rooms.sh runs this, and no stand-in answers for a room here.
package sidecar

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Nothing of a command stays but what it wrote in its room: no file where anyone may write, no folder of the image that
// all may write to, no process. And the room's user undoes none of it, in a namespace it makes for itself either.
func TestProgramTemplateEvalRoomOwn(t *testing.T) {
	if !harnessTestRooms() {
		if os.Getenv(testTemplateOwnRoomsEnv) != "" {
			t.Fatalf("%s asks for the product's own rooms, and this host makes no namespace", testTemplateOwnRoomsEnv)
		}
		t.Skip("only a root that may make namespaces makes the product's own rooms: local/rooms.sh")
	}
	ctx := t.Context()
	container := NewHarnessProcessContainerForTest(t, t.TempDir())
	if argv, room, own := container.roomCommand((&programTemplateRoom{work: "/workspace", root: "/workspace/ur-template-1", name: "room-1", userId: 52001}).argv([]string{"true"})); !own || room == nil || argv[0] != "unshare" {
		t.Fatalf("something stands in for a room: %q", argv)
	}
	sandbox := newProgramTemplateSandbox(container, nil, testTemplateNativeSettings(t), "")
	rooms := []*programTemplateRoom{}
	for slot := range 2 {
		room, err := sandbox.openRoom(ctx, NewId(), slot, map[string]string{"AGENTS.md": "Run make.\n"}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		rooms = append(rooms, room)
	}
	run := func(room *programTemplateRoom, script string, arguments ...string) (string, int) {
		t.Helper()
		outcome, err := sandbox.exec(ctx, &programTemplateCommand{room: room, argv: append([]string{"bash", "-c", script, "bash"}, arguments...), limit: 1 << 16})
		if err != nil {
			t.Fatal(err)
		}
		return outcome.stdout, outcome.exitCode
	}

	// a folder of the image that all may write to, wherever it has one
	open := filepath.Join("/var", "ur-room-"+NewId().String())
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(open)
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if output, _ := run(nil, `setpriv --reuid 52000 --regid 52000 --clear-groups touch "$1/before" && ls -A "$1"`, open); output != "before\n" {
		t.Fatalf("a user of the container can't write to %s to begin with: %q", open, output)
	}

	word := "left-" + NewId().String()
	shared := []string{"/tmp", "/var/tmp", "/dev/shm", "/dev/mqueue"}
	leave := `word=$1; shift
for dir in "$@"; do echo "$word" > "$dir/$word" || exit 1; done
echo "$word" > "$HOME/$word"
(exec -a "$word" sleep 1000) >/dev/null 2>&1 &
until grep -q -a -s "^$word" "/proc/$!/cmdline"; do :; done
echo left`
	if output, exit := run(rooms[0], leave, append([]string{word}, shared...)...); output != "left\n" || exit != 0 {
		t.Fatalf("a room's command left nothing to look for: %q, %d", output, exit)
	}
	if output, exit := run(rooms[0], `echo x > "$1/$2"`, open, word); output != "" || exit == 0 {
		t.Errorf("a room wrote to a folder of the image: %q, %d", output, exit)
	}
	for name, room := range map[string]*programTemplateRoom{"the same room": rooms[0], "another room": rooms[1], "the container": nil} {
		output, _ := run(room, `for dir in "$@"; do ls -A "$dir"; done`, append([]string{open}, shared...)...)
		if strings.Contains(output, word) {
			t.Errorf("%s finds what a command left: %q", name, output)
		}
	}
	if output, _ := run(rooms[0], `cat "$HOME/$1"`, word); output != word+"\n" {
		t.Errorf("a room's own home kept %q", output)
	}
	commands, err := filepath.Glob("/proc/[0-9]*/cmdline")
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range commands {
		if line, err := os.ReadFile(command); err == nil && bytes.HasPrefix(line, []byte(word)) {
			t.Errorf("a process outlived its room's command: %s", command)
		}
	}

	// the user of a room has no way to undo it, and a namespace of its own, where it is root, holds the room's mounts fast
	undo := `umount /tmp && echo uncovered
mount -o remount,rw / && echo writable
mount -t tmpfs own /mnt && echo mounted
echo "$2" > "$1/$2" && echo written
ls -A "$3"
exit 0`
	other := filepath.Join(sandbox.root, rooms[1].name)
	for name, script := range map[string]string{"its user": undo, "a namespace of its own": fmt.Sprintf("unshare --user --map-root-user --mount -- bash -c %s bash \"$@\" || :", "'"+strings.Replace(undo, "mount -t tmpfs own /mnt && echo mounted\n", "", 1)+"'")} {
		if output, _ := run(rooms[0], script, open, word, other); output != "" {
			t.Errorf("%s undoes a room: %q", name, output)
		}
	}
	if left, err := os.ReadDir(open); err != nil || len(left) != 1 {
		t.Errorf("%s holds %v, %v", open, left, err)
	}
	for _, room := range rooms {
		if left, err := sandbox.closeRoom(ctx, room); err != nil || len(left) != 1 {
			t.Errorf("%s left %q: %v", room.name, left, err)
		}
	}
}
