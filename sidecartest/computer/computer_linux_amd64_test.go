// What a computer owes a program on amd64 beside what computer_test.go holds everywhere: its table of system calls has the
// forms from before the -at calls, a second table for 32-bit programs and the numbers of a third, x32's. Every test that
// asks for a change has a folder of the machine at the same path as one of the computer's, so a call that slips by the
// supervisor is seen there.

package computer_test

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar/sidecartest/computer"
)

// Puts this test program into a computer, for a test to run itself there as a program that makes its own system calls.
func newGuest(t *testing.T, on *computer.Computer) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	if err := on.WriteFile("/usr/local/bin/guest", data, 0o755); err != nil {
		t.Fatal(err)
	}
}

// Runs t's own test in the computer, given words in COMPUTER_GUEST, as root where sudo is set.
func runGuest(t *testing.T, on *computer.Computer, sudo bool, words string) *computer.Result {
	t.Helper()
	argv := []string{"guest", "-test.run", "^" + t.Name() + "$"}
	if sudo {
		argv = append([]string{"sudo"}, argv...)
	}
	result, err := on.Run(t.Context(), &computer.Command{Argv: argv, Env: on.Environ("COMPUTER_GUEST=" + words)})
	if err != nil {
		t.Fatalf("%s: %v\n%+v", words, err, result)
	}
	return result
}

// Makes a system call as it is written, a string and a buffer by its address.
func ask(number int, arguments ...any) (int, syscall.Errno) {
	words := [6]uintptr{}
	held := []*byte{}
	for i, argument := range arguments {
		switch argument := argument.(type) {
		case int:
			words[i] = uintptr(argument)
		case string:
			text, err := syscall.BytePtrFromString(argument)
			if err != nil {
				panic(err)
			}
			held = append(held, text)
			words[i] = uintptr(unsafe.Pointer(text))
		case []byte:
			held = append(held, &argument[0])
			words[i] = uintptr(unsafe.Pointer(&argument[0]))
		case nil:
		default:
			panic(fmt.Sprintf("no argument of a call: %T", argument))
		}
	}
	result, _, errno := syscall.RawSyscall6(uintptr(number), words[0], words[1], words[2], words[3], words[4], words[5])
	runtime.KeepAlive(held)
	return int(result), errno
}

// Machine code as a function: its arguments are in rax, rbx and rcx, and what it leaves in rax is its result.
func machineCode(t *testing.T, code []byte) func(first uintptr, second uintptr, third uintptr) uintptr {
	t.Helper()
	page, err := syscall.Mmap(-1, 0, os.Getpagesize(), syscall.PROT_READ|syscall.PROT_WRITE|syscall.PROT_EXEC, syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS)
	if err != nil {
		t.Fatal(err)
	}
	copy(page, code)
	// a function's value is a pointer to its address
	value := &struct{ entry uintptr }{entry: uintptr(unsafe.Pointer(&page[0]))}
	return *(*func(uintptr, uintptr, uintptr) uintptr)(unsafe.Pointer(&value))
}

const atHere = unix.AT_FDCWD

// Two moments as each call takes them: utimensat's in nanoseconds, utimes' in microseconds, utime's in seconds.
func momentsOf(units ...int) []byte {
	data := []byte{}
	for _, unit := range units {
		data = binary.LittleEndian.AppendUint64(data, uint64(unit))
	}
	return data
}

// An old call and its -at form, each in a folder of its own that begins like the other's. want is the kernel's answer to
// somebody who may do it.
type oldCallTest struct {
	name string
	old  func(folder string) (string, syscall.Errno)
	at   func(folder string) (string, syscall.Errno)
	want syscall.Errno
}

var oldCallTests = func() []*oldCallTest {
	plain := func(_ int, errno syscall.Errno) (string, syscall.Errno) { return "", errno }
	read := func(descriptor int, errno syscall.Errno) (string, syscall.Errno) {
		if errno != 0 {
			return "", errno
		}
		defer syscall.Close(descriptor)
		data := make([]byte, 100)
		count, _ := syscall.Read(descriptor, data)
		return string(data[:max(count, 0)]), 0
	}
	stat := func(number int, before []any, after ...any) (string, syscall.Errno) {
		data := make([]byte, unsafe.Sizeof(syscall.Stat_t{}))
		if _, errno := ask(number, append(append(before, data), after...)...); errno != 0 {
			return "", errno
		}
		found := (*syscall.Stat_t)(unsafe.Pointer(&data[0]))
		return fmt.Sprintf("%o %d %d %d", found.Mode, found.Uid, found.Gid, found.Size), 0
	}
	link := func(number int, arguments ...any) (string, syscall.Errno) {
		data := make([]byte, 100)
		count, errno := ask(number, append(arguments, data, len(data))...)
		if errno != 0 {
			return "", errno
		}
		return string(data[:count]), 0
	}
	moment := func(name string, errno syscall.Errno) (string, syscall.Errno) {
		if errno != 0 {
			return "", errno
		}
		found := syscall.Stat_t{}
		if err := syscall.Lstat(name, &found); err != nil {
			return err.Error(), errno
		}
		return fmt.Sprint(found.Atim, found.Mtim), errno
	}
	in := func(folder string, errno func(descriptor int) syscall.Errno) syscall.Errno {
		descriptor, err := syscall.Open(folder, syscall.O_RDONLY, 0)
		if err != nil {
			return err.(syscall.Errno)
		}
		defer syscall.Close(descriptor)
		return errno(descriptor)
	}
	second := func(_ int, errno syscall.Errno) syscall.Errno { return errno }
	type answer = syscall.Errno
	// a name and what the kernel answers for it
	type named struct {
		name string
		want syscall.Errno
	}
	tests := []*oldCallTest{}
	add := func(name string, want syscall.Errno, old func(f string) (string, answer), at func(f string) (string, answer)) {
		tests = append(tests, &oldCallTest{name: name, old: old, at: at, want: want})
	}
	for _, open := range []struct {
		name  string
		file  string
		flags int
		want  syscall.Errno
	}{
		{name: "open", file: "file", flags: unix.O_RDONLY},
		{name: "open through a link", file: "link", flags: unix.O_RDONLY},
		{name: "open a link itself", file: "link", flags: unix.O_RDONLY | unix.O_NOFOLLOW, want: syscall.ELOOP},
		{name: "open what is not there", file: "missing", flags: unix.O_RDONLY, want: syscall.ENOENT},
		{name: "open to write", file: "file", flags: unix.O_RDWR},
		{name: "open to make", file: "opened", flags: unix.O_CREAT | unix.O_EXCL | unix.O_WRONLY},
		{name: "open to make it again", file: "opened", flags: unix.O_CREAT | unix.O_EXCL | unix.O_WRONLY, want: syscall.EEXIST},
	} {
		add(open.name, open.want,
			func(f string) (string, answer) { return read(ask(unix.SYS_OPEN, f+"/"+open.file, open.flags, 0o640)) },
			func(f string) (string, answer) {
				return read(ask(unix.SYS_OPENAT, atHere, f+"/"+open.file, open.flags, 0o640))
			})
	}
	for _, name := range []string{"created", "second"} {
		add("creat of "+name, 0,
			func(f string) (string, answer) { return read(ask(unix.SYS_CREAT, f+"/"+name, 0o604)) },
			func(f string) (string, answer) {
				return read(ask(unix.SYS_OPENAT, atHere, f+"/"+name, unix.O_CREAT|unix.O_WRONLY|unix.O_TRUNC, 0o604))
			})
	}
	for _, at := range []named{{name: "file"}, {name: "link"}, {name: "gone", want: syscall.ENOENT}, {name: "file/below", want: syscall.ENOTDIR}, {name: ""}} {
		name, want := at.name, at.want
		add("stat of "+name, want,
			func(f string) (string, answer) { return stat(unix.SYS_STAT, []any{f + "/" + name}) },
			func(f string) (string, answer) {
				return stat(unix.SYS_NEWFSTATAT, []any{atHere, f + "/" + name}, 0)
			})
	}
	for _, at := range []named{{name: "file"}, {name: "link"}, {name: "gone"}, {name: "missing", want: syscall.ENOENT}} {
		name, want := at.name, at.want
		add("lstat of "+name, want,
			func(f string) (string, answer) { return stat(unix.SYS_LSTAT, []any{f + "/" + name}) },
			func(f string) (string, answer) {
				return stat(unix.SYS_NEWFSTATAT, []any{atHere, f + "/" + name}, unix.AT_SYMLINK_NOFOLLOW)
			})
	}
	add("stat of no name", syscall.ENOENT,
		func(string) (string, answer) { return stat(unix.SYS_STAT, []any{""}) },
		func(string) (string, answer) { return stat(unix.SYS_NEWFSTATAT, []any{atHere, ""}, 0) })
	add("stat of no address", syscall.EFAULT,
		func(string) (string, answer) { return stat(unix.SYS_STAT, []any{nil}) },
		func(string) (string, answer) { return stat(unix.SYS_NEWFSTATAT, []any{atHere, nil}, 0) })
	for _, access := range []struct {
		name string
		mode int
		want syscall.Errno
	}{{name: "file", mode: unix.R_OK}, {name: "link", mode: unix.W_OK}, {name: "empty", mode: unix.X_OK}, {name: "gone", want: syscall.ENOENT}} {
		add(fmt.Sprintf("access %d of %s", access.mode, access.name), access.want,
			func(f string) (string, answer) { return plain(ask(unix.SYS_ACCESS, f+"/"+access.name, access.mode)) },
			func(f string) (string, answer) {
				return plain(ask(unix.SYS_FACCESSAT, atHere, f+"/"+access.name, access.mode))
			})
	}
	for _, at := range []named{{name: "link"}, {name: "gone"}, {name: "file", want: syscall.EINVAL}, {name: "missing", want: syscall.ENOENT}} {
		name, want := at.name, at.want
		add("readlink of "+name, want,
			func(f string) (string, answer) { return link(unix.SYS_READLINK, f+"/"+name) },
			func(f string) (string, answer) { return link(unix.SYS_READLINKAT, atHere, f+"/"+name) })
	}
	for _, name := range []string{"", "full"} {
		add("getdents of "+name, 0,
			func(f string) (string, answer) { return entriesOf(unix.SYS_GETDENTS, f+"/"+name) },
			func(f string) (string, answer) { return entriesOf(unix.SYS_GETDENTS64, f+"/"+name) })
	}
	for _, at := range []named{{name: "made"}, {name: "made/below"}, {name: "made", want: syscall.EEXIST}, {name: "missing/below", want: syscall.ENOENT}} {
		add("mkdir of "+at.name, at.want,
			func(f string) (string, answer) { return plain(ask(unix.SYS_MKDIR, f+"/"+at.name, 0o750)) },
			func(f string) (string, answer) { return plain(ask(unix.SYS_MKDIRAT, atHere, f+"/"+at.name, 0o750)) })
	}
	for _, at := range []named{{name: "empty"}, {name: "full", want: syscall.ENOTEMPTY}, {name: "file", want: syscall.ENOTDIR}, {name: "missing", want: syscall.ENOENT}} {
		name, want := at.name, at.want
		add("rmdir of "+name, want,
			func(f string) (string, answer) { return plain(ask(unix.SYS_RMDIR, f+"/"+name)) },
			func(f string) (string, answer) {
				return plain(ask(unix.SYS_UNLINKAT, atHere, f+"/"+name, unix.AT_REMOVEDIR))
			})
	}
	for _, at := range []named{{name: "third"}, {name: "gone"}, {name: "full", want: syscall.EISDIR}, {name: "missing", want: syscall.ENOENT}} {
		name, want := at.name, at.want
		add("unlink of "+name, want,
			func(f string) (string, answer) { return plain(ask(unix.SYS_UNLINK, f+"/"+name)) },
			func(f string) (string, answer) { return plain(ask(unix.SYS_UNLINKAT, atHere, f+"/"+name, 0)) })
	}
	for _, at := range []named{{name: "second"}, {name: "missing", want: syscall.ENOENT}} {
		name, want := at.name, at.want
		add("rename of "+name, want,
			func(f string) (string, answer) {
				return plain(ask(unix.SYS_RENAME, f+"/"+name, f+"/full/renamed"))
			},
			func(f string) (string, answer) {
				return plain(ask(unix.SYS_RENAMEAT, atHere, f+"/"+name, atHere, f+"/full/renamed"))
			})
	}
	for _, at := range []named{{name: "hard"}, {name: "file", want: syscall.EEXIST}} {
		name, want := at.name, at.want
		add("link to "+name, want,
			func(f string) (string, answer) { return plain(ask(unix.SYS_LINK, f+"/file", f+"/"+name)) },
			func(f string) (string, answer) {
				return plain(ask(unix.SYS_LINKAT, atHere, f+"/file", atHere, f+"/"+name, 0))
			})
		add("symlink at "+name+" soft", 0,
			func(f string) (string, answer) { return plain(ask(unix.SYS_SYMLINK, "full/"+name, f+"/"+name+"-soft")) },
			func(f string) (string, answer) {
				return plain(ask(unix.SYS_SYMLINKAT, "full/"+name, atHere, f+"/"+name+"-soft"))
			})
	}
	add("mknod", 0,
		func(f string) (string, answer) { return plain(ask(unix.SYS_MKNOD, f+"/fifo", unix.S_IFIFO|0o600, 0)) },
		func(f string) (string, answer) {
			return plain(ask(unix.SYS_MKNODAT, atHere, f+"/fifo", unix.S_IFIFO|0o600, 0))
		})
	for _, at := range []named{{name: "link"}, {name: "missing", want: syscall.ENOENT}} {
		name, want := at.name, at.want
		add("chmod of "+name, want,
			func(f string) (string, answer) { return plain(ask(unix.SYS_CHMOD, f+"/"+name, 0o611)) },
			func(f string) (string, answer) { return plain(ask(unix.SYS_FCHMODAT, atHere, f+"/"+name, 0o611)) })
		add("chown of "+name, want,
			func(f string) (string, answer) { return plain(ask(unix.SYS_CHOWN, f+"/"+name, -1, -1)) },
			func(f string) (string, answer) {
				return plain(ask(unix.SYS_FCHOWNAT, atHere, f+"/"+name, -1, -1, 0))
			})
		add("lchown of "+name, want,
			func(f string) (string, answer) { return plain(ask(unix.SYS_LCHOWN, f+"/"+name, -1, -1)) },
			func(f string) (string, answer) {
				return plain(ask(unix.SYS_FCHOWNAT, atHere, f+"/"+name, -1, -1, unix.AT_SYMLINK_NOFOLLOW))
			})
	}
	add("utime", 0,
		func(f string) (string, answer) {
			return moment(f+"/file", second(ask(unix.SYS_UTIME, f+"/link", momentsOf(1000, 2000))))
		},
		func(f string) (string, answer) {
			return moment(f+"/file", second(ask(unix.SYS_UTIMENSAT, atHere, f+"/link", momentsOf(1000, 0, 2000, 0), 0)))
		})
	add("utimes", 0,
		func(f string) (string, answer) {
			return moment(f+"/file", second(ask(unix.SYS_UTIMES, f+"/file", momentsOf(3000, 5, 4000, 6))))
		},
		func(f string) (string, answer) {
			return moment(f+"/file", second(ask(unix.SYS_UTIMENSAT, atHere, f+"/file", momentsOf(3000, 5000, 4000, 6000), 0)))
		})
	add("futimesat", 0,
		func(f string) (string, answer) {
			return moment(f+"/file", in(f+"/full", func(folder int) syscall.Errno {
				return second(ask(unix.SYS_FUTIMESAT, folder, "../file", momentsOf(5000, 7, 6000, 8)))
			}))
		},
		func(f string) (string, answer) {
			return moment(f+"/file", in(f+"/full", func(folder int) syscall.Errno {
				return second(ask(unix.SYS_UTIMENSAT, folder, "../file", momentsOf(5000, 7000, 6000, 8000), 0))
			}))
		})
	add("futimesat of an open file", 0,
		func(f string) (string, answer) {
			return moment(f+"/full", in(f+"/full", func(folder int) syscall.Errno {
				return second(ask(unix.SYS_FUTIMESAT, folder, nil, momentsOf(7000, 0, 8000, 0)))
			}))
		},
		func(f string) (string, answer) {
			return moment(f+"/full", in(f+"/full", func(folder int) syscall.Errno {
				return second(ask(unix.SYS_UTIMENSAT, folder, nil, momentsOf(7000, 0, 8000, 0), 0))
			}))
		})
	return tests
}()

// A folder's entries by the kernel's list, sorted, each with its kind.
func entriesOf(number int, name string) (string, syscall.Errno) {
	folder, err := syscall.Open(name, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return "", err.(syscall.Errno)
	}
	defer syscall.Close(folder)
	entries := []string{}
	for {
		data := make([]byte, 32*1024)
		count, errno := ask(number, folder, data, len(data))
		if errno != 0 {
			return "", errno
		}
		if count == 0 {
			slices.Sort(entries)
			return strings.Join(entries, "\n"), 0
		}
		for data = data[:count]; 0 < len(data); {
			entry := data[:binary.LittleEndian.Uint16(data[16:])]
			data = data[len(entry):]
			kind, start := entry[18], 19
			if number == unix.SYS_GETDENTS {
				kind, start = entry[len(entry)-1], 18
			}
			text, _, _ := strings.Cut(string(entry[start:]), "\x00")
			entries = append(entries, fmt.Sprintf("%s %d", text, kind))
		}
	}
}

// Lays the folders out that the calls work in, and says whose words their files hold.
func layOldCallFolders(t *testing.T, folder string, whose string, write func(name string, data []byte, mode fs.FileMode) error, host func(name string) string) {
	t.Helper()
	for _, way := range []string{"whole", "relative"} {
		for _, form := range []string{"old", "at"} {
			below := filepath.Join(folder, way, form)
			for _, name := range []string{"file", "second", "third", "full/inside"} {
				if err := write(below+"/"+name, []byte(whose+" "+name), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Mkdir(host(below+"/empty"), 0o755); err != nil {
				t.Fatal(err)
			}
			for name, target := range map[string]string{"link": "file", "gone": "nowhere"} {
				if err := os.Symlink(target, host(below+"/"+name)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

// Everything in a folder of the machine: each entry's mode, size, last change and content.
func machineFiles(t *testing.T, folder string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(folder, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		files[name] = fmt.Sprint(info.Mode(), info.Size(), info.ModTime())
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(name)
			files[name] += " " + string(data)
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// Lays a folder out on the machine too, by its path there, and answers what holds that nothing changed it.
func newMachineFolder(t *testing.T) (folder string, unchanged func()) {
	t.Helper()
	folder = t.TempDir()
	layOldCallFolders(t, folder, "the machine's", func(name string, data []byte, mode fs.FileMode) error {
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			return err
		}
		return os.WriteFile(name, data, mode)
	}, func(name string) string { return name })
	before := machineFiles(t, folder)
	return folder, func() {
		t.Helper()
		if after := machineFiles(t, folder); !maps.Equal(before, after) {
			t.Errorf("the machine's own folder changed: got\n%v\nwant\n%v", after, before)
		}
	}
}

// Every call the -at forms replaced does what its -at form does, for the person where they may write and where they may
// not, and for root; and none reaches the machine's files.
func TestComputerFollowsTheOldCalls(t *testing.T) {
	if folder, ok := os.LookupEnv("COMPUTER_GUEST"); ok {
		mayWrite := strings.HasPrefix(folder, "may ")
		folder = strings.TrimPrefix(folder, "may ")
		// a login's umask would take from the modes the calls name
		syscall.Umask(0)
		for _, way := range []string{"whole", "relative"} {
			for _, test := range oldCallTests {
				answers := map[string]string{}
				for form, call := range map[string]func(string) (string, syscall.Errno){"old": test.old, "at": test.at} {
					below := filepath.Join(folder, way, form)
					if err := os.Chdir(below); err != nil {
						t.Fatal(err)
					}
					if way == "relative" {
						below = "."
					}
					text, errno := call(below)
					if mayWrite && errno != test.want {
						t.Errorf("%s, %s, %s: got %v, want %v", test.name, way, form, errno, test.want)
					}
					if strings.Contains(text, "machine") {
						t.Errorf("%s, %s, %s: read the machine's file: %s", test.name, way, form, text)
					}
					answers[form] = fmt.Sprintf("%s: %s", errno.Error(), text)
				}
				if answers["old"] != answers["at"] {
					t.Errorf("%s, %s: got %q, and %q from the -at form", test.name, way, answers["old"], answers["at"])
				}
			}
		}
		return
	}
	machine, unchanged := newMachineFolder(t)
	for _, scene := range []struct {
		name   string
		folder string
		root   bool
		may    bool
	}{
		{name: "the person at home", folder: "/home/dana/calls", may: true},
		{name: "the person elsewhere", folder: "/usr/local/lib/calls"},
		{name: "the person at a path of the machine's", folder: machine},
		{name: "root at a path of the machine's", folder: machine, root: true, may: true},
	} {
		on := newComputer(t, &computer.Args{Family: computer.Plain})
		newGuest(t, on)
		layOldCallFolders(t, scene.folder, "the computer's", on.WriteFile, on.Host)
		before, err := on.Files(scene.folder)
		if err != nil {
			t.Fatal(err)
		}
		words := scene.folder
		if scene.may {
			words = "may " + words
		}
		if result := runGuest(t, on, scene.root, words); result.Exit != 0 {
			t.Errorf("%s: exit %d\n%s\n%s", scene.name, result.Exit, result.Stdout, result.Stderr)
		}
		after, err := on.Files(scene.folder)
		if err != nil {
			t.Fatal(err)
		}
		// the two forms left the same files, and asked for the same changes in the log's words
		files, writes := map[string]map[string]string{}, map[string][]string{}
		for _, way := range []string{"whole", "relative"} {
			for _, form := range []string{"old", "at"} {
				below := filepath.Join(scene.folder, way, form)
				key := way + " " + form
				files[key] = map[string]string{}
				for name, file := range after {
					if inside, ok := strings.CutPrefix(name, below); ok {
						files[key][inside] = file
					}
				}
				for _, write := range on.Writes() {
					if inside, ok := strings.CutPrefix(write.Path, below); ok {
						writes[key] = append(writes[key], fmt.Sprint(write.Kind, " ", inside, " ", write.Root, " ", write.Refused))
						if write.Refused && scene.may || write.Root != scene.root {
							t.Errorf("%s: %+v", scene.name, write)
						}
					}
				}
			}
			if old, at := files[way+" old"], files[way+" at"]; len(old) == 0 || !maps.Equal(old, at) {
				t.Errorf("%s, %s: the old calls left\n%v\nand the -at forms\n%v", scene.name, way, old, at)
			}
			if old, at := writes[way+" old"], writes[way+" at"]; len(old) < 20 || !slices.Equal(old, at) {
				t.Errorf("%s, %s: the old calls asked for\n%s\nand the -at forms for\n%s", scene.name, way, strings.Join(old, "\n"), strings.Join(at, "\n"))
			}
		}
		if scene.folder == "/usr/local/lib/calls" && !maps.Equal(before, after) {
			t.Errorf("%s: got\n%v\nwant\n%v", scene.name, after, before)
		}
		unchanged()
	}
}

// Neither list of a folder's entries gives away which of them the machine lent.
func TestComputerHidesWhatIsLentFromTheOldList(t *testing.T) {
	if os.Getenv("COMPUTER_GUEST") != "" {
		old, errno := entriesOf(unix.SYS_GETDENTS, "/usr/share")
		at, atErrno := entriesOf(unix.SYS_GETDENTS64, "/usr/share")
		if errno != 0 || atErrno != 0 || old != at || !strings.Contains(old, fmt.Sprintf(" %d", unix.DT_UNKNOWN)) || strings.Contains(old+"\n", fmt.Sprintf(" %d\n", unix.DT_LNK)) {
			t.Fatalf("got %v and\n%s\nand of the -at form %v and\n%s", errno, old, atErrno, at)
		}
		return
	}
	on := newComputer(t, &computer.Args{Family: computer.Plain})
	newGuest(t, on)
	if result := runGuest(t, on, false, "list"); result.Exit != 0 {
		t.Fatalf("got %+v", result)
	}
}

// The programs a shell starts make both forms of the calls, as the C library picks them.
func TestComputerKeepsAShellOffTheMachine(t *testing.T) {
	machine, unchanged := newMachineFolder(t)
	on := newComputer(t, &computer.Args{Family: computer.Plain})
	layOldCallFolders(t, machine, "the computer's", on.WriteFile, on.Host)
	// whole paths, which a call that slips by takes to the machine's folder
	words := `d=` + machine + `/whole/old
cat $d/file; echo; cat $d/link; echo; readlink $d/gone
mkdir $d/made; mkdir -p $d/made/deep/er; rmdir $d/empty; echo new > $d/new; cp $d/file $d/copy; mv $d/second $d/moved; rm $d/third; rm -r $d/full
ln $d/file $d/hard; ln -s file $d/soft; mkfifo $d/fifo; mknod $d/node p; touch -d @1000 $d/file; chmod 600 $d/file; truncate -s 3 $d/copy; install -m 700 $d/file $d/kept
python3 -c 'import os, sys
os.mkdir(sys.argv[1]); os.rmdir(sys.argv[1]); open(sys.argv[1], "w").close(); os.rename(*sys.argv[1:]); os.utime(sys.argv[2], (1, 2)); os.chmod(sys.argv[2], 0o640)
os.link(sys.argv[2], sys.argv[1]); os.unlink(sys.argv[1]); os.symlink("python", sys.argv[1])' $d/py $d/python
stat -c '%a %Y %s' $d/file $d/python; ls $d | tr '\n' ' '`
	want := "the computer's file\nthe computer's file\nnowhere\n600 1000 19\n640 2 0\ncopy fifo file gone hard kept link made moved new node py python soft "
	if got := shell(t, on, 0, "sudo sh -c \"$(cat <<'END'\n"+words+"\nEND\n)\""); got.Stdout != want {
		t.Errorf("got\n%s\n%s\nwant\n%s", got.Stdout, got.Stderr, want)
	}
	unchanged()
	// and the person, who may write there only where the machine keeps its temporary folders in /tmp
	shell(t, on, 0, words+" > /dev/null 2>&1; true")
	unchanged()
}

// A child of fork or vfork, whose number stands for the flags clone takes, is a process of its own, whatever is left where
// clone has them.
func TestComputerFollowsForkAndVfork(t *testing.T) {
	if os.Getenv("COMPUTER_GUEST") != "" {
		// the child makes a folder of its own and ends
		run := machineCode(t, []byte{
			0x49, 0x89, 0xc4, // mov r12, rax
			0x89, 0xd8, // mov eax, ebx
			0xbf, 0x00, 0x01, 0x01, 0x00, // mov edi, CLONE_THREAD|CLONE_VM
			0x0f, 0x05, // syscall
			0x85, 0xc0, // test eax, eax
			0x75, 0x18, // jnz to ret
			0x4c, 0x89, 0xe7, // mov rdi, r12
			0xbe, 0xed, 0x01, 0x00, 0x00, // mov esi, 0755
			0xb8, unix.SYS_MKDIR, 0x00, 0x00, 0x00, // mov eax, mkdir
			0x0f, 0x05, // syscall
			0x31, 0xff, // xor edi, edi
			0xb8, unix.SYS_EXIT, 0x00, 0x00, 0x00, // mov eax, exit
			0x0f, 0x05, // syscall
			0xc3, // ret
		})
		for _, made := range []struct {
			number uintptr
			name   string
		}{{number: unix.SYS_FORK, name: "forked"}, {number: unix.SYS_VFORK, name: "vforked"}} {
			number, name := made.number, made.name
			path := append([]byte("/home/dana/"+name), 0)
			pid := int(run(uintptr(unsafe.Pointer(&path[0])), number, 0))
			runtime.KeepAlive(path)
			var status syscall.WaitStatus
			if ended, err := syscall.Wait4(pid, &status, 0, nil); pid <= 0 || err != nil || ended != pid || status.ExitStatus() != 0 {
				t.Fatalf("%s: got %d, then %d, %v and %v", name, pid, ended, status, err)
			}
			fmt.Printf("%s %d\n", name, pid)
		}
		return
	}
	on := newComputer(t, &computer.Args{Family: computer.Plain})
	newGuest(t, on)
	result := runGuest(t, on, false, "fork")
	if result.Exit != 0 {
		t.Fatalf("got %+v", result)
	}
	for _, name := range []string{"forked", "vforked"} {
		at := slices.IndexFunc(on.Writes(), func(write computer.Write) bool { return write.Path == "/home/dana/"+name })
		if at < 0 || !on.Exists("/home/dana/"+name) || !strings.Contains(result.Stdout, fmt.Sprintf("%s %d\n", name, on.Writes()[at].Pid)) {
			t.Fatalf("%s: got %+v from\n%s", name, on.Writes(), result.Stdout)
		}
	}
}

// The same numbers with x32's bit are no way past the supervisor, nor are the 32-bit table's.
func TestComputerRefusesTheOtherTables(t *testing.T) {
	const x32Bit = 0x40000000
	folder := os.Getenv("COMPUTER_GUEST")
	if name, ok := strings.CutPrefix(folder, "x32 "); ok {
		for number, arguments := range map[int][]any{
			unix.SYS_MKDIR: {name + "/x32", 0o755}, unix.SYS_MKDIRAT: {atHere, name + "/x32", 0o755}, unix.SYS_UNLINK: {name + "/file"}, unix.SYS_GETPID: nil,
		} {
			if _, errno := ask(x32Bit|number, arguments...); errno != syscall.ENOSYS {
				t.Errorf("the call %d of x32: got %v, want %v", number, errno, syscall.ENOSYS)
			}
		}
		if _, errno := ask(-1); errno != syscall.ENOSYS {
			t.Errorf("no call: got %v", errno)
		}
		return
	}
	if name, ok := strings.CutPrefix(folder, "32-bit "); ok {
		// it ends here, and leaves no core on the machine: 1 is the size that keeps the kernel from handing it on
		if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 1, Max: 1}); err != nil {
			t.Fatal(err)
		}
		page, err := syscall.Mmap(-1, 0, os.Getpagesize(), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS|syscall.MAP_32BIT)
		if err != nil {
			t.Fatal(err)
		}
		copy(page, name+"/32-bit")
		run := machineCode(t, []byte{
			0x89, 0xc3, // mov ebx, eax
			0xb9, 0xed, 0x01, 0x00, 0x00, // mov ecx, 0755
			0xb8, 39, 0x00, 0x00, 0x00, // mov eax, that table's mkdir
			0xcd, 0x80, // int 0x80
			0xc3, // ret
		})
		fmt.Println("the 32-bit mkdir answered", int32(run(uintptr(unsafe.Pointer(&page[0])), 0, 0)))
		return
	}
	machine, unchanged := newMachineFolder(t)
	on := newComputer(t, &computer.Args{Family: computer.Plain})
	newGuest(t, on)
	layOldCallFolders(t, machine, "the computer's", on.WriteFile, on.Host)
	before, err := on.Files(machine)
	if err != nil {
		t.Fatal(err)
	}
	if result := runGuest(t, on, true, "x32 "+machine+"/whole/old"); result.Exit != 0 {
		t.Errorf("x32: got %+v", result)
	}
	if result := runGuest(t, on, true, "32-bit "+machine+"/whole/old"); result.Exit != 128+int(syscall.SIGSYS) || result.Stdout != "" {
		t.Errorf("32-bit: got %+v, want its end by %v", result, syscall.SIGSYS)
	}
	unchanged()
	if after, err := on.Files(machine); err != nil || !maps.Equal(before, after) {
		t.Errorf("got\n%v\nwant\n%v\n%v", after, before, err)
	}
}

// The wall clock has two older doors: time's own call, and the page where programs from before the vdso call it and
// gettimeofday.
func TestComputerHasItsClockAtTheOlderDoors(t *testing.T) {
	if os.Getenv("COMPUTER_GUEST") != "" {
		show := func(door string, seconds int) { fmt.Println("at", door, seconds) }
		held := make([]byte, 16)
		seconds, errno := ask(unix.SYS_TIME, held)
		if errno != 0 || int(binary.LittleEndian.Uint64(held)) != seconds {
			t.Errorf("time: got %d and %v, and %v at its address", seconds, errno, held)
		}
		show("time", seconds)
		seconds, _ = ask(unix.SYS_TIME, nil)
		show("time with no address", seconds)
		// a nil page, which no program can write
		if _, errno := ask(unix.SYS_TIME, 8); errno != syscall.EFAULT {
			t.Errorf("time at an address that is not there: got %v", errno)
		}
		maps, err := os.ReadFile("/proc/self/maps")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(maps), "[vsyscall]") {
			fmt.Println("this machine has no vsyscall page")
			return
		}
		run := machineCode(t, []byte{
			0x48, 0x89, 0xdf, // mov rdi, rbx
			0x48, 0x89, 0xce, // mov rsi, rcx
			0xff, 0xd0, // call rax
			0xc3, // ret
		})
		const gettimeofdayDoor, timeDoor = 0xffffffffff600000, 0xffffffffff600400
		clear(held)
		show("the page's time", int(run(timeDoor, uintptr(unsafe.Pointer(&held[0])), 0)))
		show("the page's time's address", int(binary.LittleEndian.Uint64(held)))
		zone := []byte{1, 2, 3, 4, 5, 6, 7, 8}
		if result := run(gettimeofdayDoor, uintptr(unsafe.Pointer(&held[0])), uintptr(unsafe.Pointer(&zone[0]))); result != 0 || 1_000_000 <= binary.LittleEndian.Uint64(held[8:]) || binary.LittleEndian.Uint32(zone[4:]) == 0x08070605 {
			t.Errorf("the page's gettimeofday: got %d, %v and the zone %v", result, held, zone)
		}
		show("the page's gettimeofday", int(binary.LittleEndian.Uint64(held)))
		runtime.KeepAlive(held)
		return
	}
	for _, offset := range []time.Duration{0, -400 * 24 * time.Hour} {
		on := newComputer(t, &computer.Args{Family: computer.Plain, ClockMoves: true, ClockOffset: offset})
		newGuest(t, on)
		want := time.Now().Add(offset).Unix()
		result := runGuest(t, on, false, "clock")
		if result.Exit != 0 {
			t.Fatalf("got %+v", result)
		}
		doors := 0
		for line := range strings.Lines(result.Stdout) {
			line, ok := strings.CutPrefix(strings.TrimSpace(line), "at ")
			if !ok {
				continue
			}
			doors += 1
			got, err := strconv.ParseInt(line[strings.LastIndex(line, " ")+1:], 10, 64)
			if err != nil || got < want || want+60 < got {
				t.Errorf("%s, want %d", line, want)
			}
		}
		if doors != 5 && !(doors == 2 && strings.Contains(result.Stdout, "no vsyscall page")) {
			t.Errorf("got\n%s", result.Stdout)
		}
	}
}
