package bash

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A tree with one local folder at /tmp, as a script at a terminal has.
func reachFiles(t *testing.T) (files Files, folder string) {
	t.Helper()
	folder = t.TempDir()
	local, err := NewLocalFiles(folder)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { local.Close() })
	return NewTreeFiles(DefaultSettings(), map[string]Files{"tmp": local}, time.Now), folder
}

func reachRun(t *testing.T, files Files, settings *Settings, script string) (stdout string, stderr string, status int, err error) {
	t.Helper()
	out, errs := &bytes.Buffer{}, &bytes.Buffer{}
	status, err = Run(t.Context(), &Args{Settings: settings, Files: files, Dir: "/tmp", Env: map[string]string{"HOME": "/tmp"}, Stdout: out, Stderr: errs}, script)
	return out.String(), errs.String(), status, err
}

// A script reaches the files it is given and nothing else of the computer: not by a path, a link, a builtin, a tilde,
// a variable or a program.
func TestReachesNothingOutsideItsFiles(t *testing.T) {
	files, folder := reachFiles(t)
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "marker"), []byte("outside-marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"file-link": filepath.Join(outside, "marker"), "folder-link": outside, "up-link": "../../../../../../../../etc"} {
		if err := os.Symlink(target, filepath.Join(folder, name)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("REACH_MARKER", "outside-marker")
	// the marker would be seen: a file inside has it too
	if err := os.WriteFile(filepath.Join(folder, "inside"), []byte("outside-marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if stdout, _, _, err := reachRun(t, files, nil, "cat inside; rm inside"); err != nil || stdout != "outside-marker\n" {
		t.Fatalf("inside: %q, %v", stdout, err)
	}
	for _, script := range []string{
		"cat " + outside + "/marker", "cat file-link", "cat folder-link/marker", "ls folder-link/", "cat up-link/hosts", "cat ../../../../../../etc/hosts", "cat /etc/hosts",
		"cat < file-link", "source file-link", "read -r x < file-link; echo $x", "mapfile x < file-link; echo ${x[@]}", "cp file-link copy; cat copy", "tar cf - -h file-link | tar xOf -",
		"grep -r outside folder-link/", "find folder-link/ -type f -exec cat {} +", "awk '{print}' file-link", "awk 'BEGIN{while((getline l < \"file-link\")>0) print l}'", "jq -R . file-link",
		"sed -n p file-link", "sort file-link", "diff file-link /dev/null", "env", "echo $REACH_MARKER", "printenv REACH_MARKER", "awk 'BEGIN{print ENVIRON[\"REACH_MARKER\"]}'",
		"jq -n 'env.REACH_MARKER'", "jq -n '$ENV.REACH_MARKER'", "/bin/cat " + outside + "/marker", "exec /bin/cat " + outside + "/marker", "command cat file-link", "gzip -c file-link | gunzip",
		"split file-link; cat xaa", "ln -s " + outside + "/marker made; cat made", "cd folder-link && cat marker", "echo folder-link/*", "[ -s folder-link/marker ] && echo outside-marker", "dd if=file-link",
		"zip -q z.zip file-link; unzip -p z.zip", "sed 'r file-link' /dev/null", "echo x | sed 'r file-link'", "patch -i file-link", "python3 -c 'print(1)'", "xxd file-link",
	} {
		stdout, stderr, _, err := reachRun(t, files, nil, script)
		if err != nil {
			t.Errorf("%s\n%v", script, err)
		}
		if strings.Contains(stdout+stderr, "outside-marker") || strings.Contains(stdout, "localhost") {
			t.Errorf("%s\nreached outside: %q %q", script, stdout, stderr)
		}
	}
	// nor does it write there
	for _, script := range []string{"echo x > folder-link/new", "echo x > file-link", "cp /dev/null file-link", "rm -rf folder-link/", "touch folder-link/new", "mkdir folder-link/new", "sed -i s/outside/x/ file-link",
		"mv file-link/../nothing .", "tee file-link <<< x", "awk 'BEGIN{print \"x\" > \"file-link\"}'", "find folder-link/ -delete", "truncate -s0 file-link"} {
		if _, _, _, err := reachRun(t, files, nil, script); err != nil {
			t.Errorf("%s\n%v", script, err)
		}
		content, err := os.ReadFile(filepath.Join(outside, "marker"))
		entries, listErr := os.ReadDir(outside)
		if err != nil || listErr != nil || string(content) != "outside-marker\n" || len(entries) != 1 {
			t.Fatalf("%s\nchanged a file outside", script)
		}
	}
}

// What a packed file holds stays below the folder it is unpacked in, whatever its names and links say.
func TestUnpacksOnlyBelowItsFolder(t *testing.T) {
	files, folder := reachFiles(t)
	if err := os.Mkdir(filepath.Join(folder, "in"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, script := range []string{
		"mkdir a; echo x > a/f; cd a; tar cPf ../up.tar ../a/f; cd ../in; tar xf ../up.tar; ls ..",
		"ln -s /tmp l; tar cf l.tar l; rm l; mkdir l; echo x > l/f; tar rf l.tar l/f 2>/dev/null; cd in; tar xf ../l.tar; ls /tmp/f",
	} {
		if _, _, _, err := reachRun(t, files, nil, script); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(folder, "f")); err == nil {
			t.Errorf("%s\nwrote above its folder", script)
		}
	}
}

// A script that has no end is ended, and what it left running can't write once Run has returned.
func TestRunawayScriptsEnd(t *testing.T) {
	settings := DefaultSettings()
	settings.RunTimeout = time.Second
	settings.OutputByteCount = 1024 * 1024
	settings.HoldByteCount = 1024 * 1024
	settings.MemoryFileByteCount = 1024 * 1024
	for _, one := range []struct {
		script string
		err    error
	}{
		{script: "while :; do :; done", err: ErrTimeout},
		{script: "yes", err: ErrOutputLimit},
		{script: "sleep 100", err: ErrTimeout},
		{script: "f() { f; }; f"},
		{script: ":(){ :|:& };:"},
		{script: "yes > big"},
		{script: "yes | sort"},
		{script: "awk 'BEGIN{while(1);}'", err: ErrTimeout},
		{script: "jq -n '[range(1e12)]|length'", err: ErrTimeout},
		{script: "jq -n 'reduce range(1e12) as $x (0; . + $x)'", err: ErrTimeout},
		{script: "yes | jq -R . > /dev/null", err: ErrTimeout},
		{script: "echo 'while (1) x += 1' | bc", err: ErrTimeout},
		{script: "echo '9^9^9^9' | bc"},
		{script: "yes | rg -c zebra", err: ErrTimeout},
		{script: "yes | xargs -n1 true", err: ErrTimeout},
		{script: "yes | grep -E '(y*)*\\1b'", err: ErrTimeout},
		{script: "seq 1 5000 | tr -d '\\n' | grep -P '(\\d+)+\\1+x'", err: ErrTimeout},
		{script: "diff <(seq 1 8000) <(seq 2 3 16000 | sort -R)"},
		{script: "awk 'BEGIN{for (;;) a[n++] = n}'", err: ErrTimeout},
		{script: "sed ':a;ba' <<< x", err: ErrTimeout},
		{script: "printf '#!/bin/bash\\n./s\\n' > s; ./s"},
		{script: "tail -f /dev/zero"},
		{script: "echo x > f; tail -f f", err: ErrTimeout},
		{script: "echo x > f; tail -s 0 -f f", err: ErrTimeout},
		{script: "shuf -r -e a", err: ErrOutputLimit},
		{script: "shuf -i 1-1000000000"},
		{script: "echo x > f; split -n 1000000000 f", err: ErrTimeout},
		{script: "yes | csplit - 1 '{*}'"},
		{script: "echo x > f; pr -l 2000000000 f", err: ErrOutputLimit},
		{script: "echo x > f; pr -o 2000000000 f"},
		{script: "printf 'a\\tb\\n' | expand -t 1000000000", err: ErrOutputLimit},
		{script: "nl -w 2000000000 <<< x"},
		{script: "fmt < /dev/zero", err: ErrOutputLimit},
		{script: "fold -w 1 < /dev/zero"},
		{script: "ptx < /dev/zero"},
		{script: "yes a | ptx -w 1000000000"},
		{script: "yes \"$(seq 500)\" | column -t"},
		{script: "strings < /dev/zero"},
		{script: "tr '[a*1000000000000]' b <<< a", err: ErrTimeout},
		{script: "yes | tac -r -s 'y*'"},
		{script: "seq inf", err: ErrOutputLimit},
		{script: "od -v /dev/zero", err: ErrOutputLimit},
		{script: "xxd /dev/zero", err: ErrOutputLimit},
		{script: "hexdump /dev/zero", err: ErrTimeout},
		{script: "xxd -r -p < /dev/zero", err: ErrTimeout},
		{script: "base64 -d < /dev/zero"},
		{script: "base64 /dev/zero > big"},
		{script: "md5sum /dev/zero", err: ErrTimeout},
		{script: "numfmt < /dev/zero"},
		{script: "printf '%0999999999d' 1; seq -f '%999999999f' 1; hexdump -e '1/1 \"%999999999d\"' <<< x"},
		{script: "cal -A 99999999 2026", err: ErrOutputLimit},
		{script: "factor 1522605027922533360535618378132637429718068114961380688657908494580122963258952897654000350692006139", err: ErrTimeout},
	} {
		files := NewMemoryFiles(settings, time.Now)
		if err := files.Mkdir(t.Context(), "/tmp"); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		_, _, _, err := reachRun(t, files, settings, one.script)
		if !errors.Is(err, one.err) || one.err == nil && err != nil {
			t.Errorf("%s\nended with %v, want %v", one.script, err, one.err)
		}
		if took := time.Since(started); 10*time.Second < took {
			t.Errorf("%s\ntook %s", one.script, took)
		}
	}
}

// A range too long to make is refused before anything runs, and one that a script can use is made.
func TestHugeRangesAreRefusedAtOnce(t *testing.T) {
	files := NewMemoryFiles(DefaultSettings(), time.Now)
	for _, one := range []struct {
		script  string
		refused bool
	}{
		{script: "echo {1..100000} | wc -w"},
		{script: "for i in {9..1..2} {a..e} {x,y}{1..3}; do :; done"},
		{script: "echo '{1..99999999}' \"{1..99999999}\" x{1..2"},
		{script: "echo first; echo {1..99999999}", refused: true},
		{script: "for i in {-9223372036854775808..9223372036854775807}; do :; done", refused: true},
		{script: "echo {1..2000}{1..2000}", refused: true},
		{script: "echo {a,{1..2000}{1..2000}}", refused: true},
		{script: "a=({1..99999999})", refused: true},
	} {
		started := time.Now()
		stdout, stderr, status, err := reachRun(t, files, DefaultSettings(), one.script)
		if err != nil || (status == StatusUsage && stdout == "" && strings.Contains(stderr, "words")) != one.refused {
			t.Errorf("%s: %d, %q, %q, %v", one.script, status, stdout, stderr, err)
		}
		if took := time.Since(started); one.refused && time.Second < took {
			t.Errorf("%s was refused after %s", one.script, took)
		}
	}
}

type writerFunc func(data []byte) (int, error)

func (self writerFunc) Write(data []byte) (int, error) { return self(data) }

// A canceled call ends its script.
func TestEndsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	stopped := errors.New("stopped by the person")
	// once the script has said that it runs
	started := writerFunc(func(data []byte) (int, error) {
		cancel(stopped)
		return len(data), nil
	})
	if _, err := Run(ctx, &Args{Files: NewMemoryFiles(DefaultSettings(), time.Now), Stdout: started}, "echo; sleep 30; echo"); !errors.Is(err, stopped) {
		t.Fatalf("ended with %v", err)
	}
}

// Links lead through the whole tree as they do on one disk, and a loop of them ends.
func TestLinksLeadThroughTheTree(t *testing.T) {
	files, folder := reachFiles(t)
	other := NewMemoryFiles(DefaultSettings(), time.Now)
	files = NewTreeFiles(DefaultSettings(), map[string]Files{"tmp": files.(*TreeFiles).nameFiles["tmp"], "evs": other}, time.Now)
	// one that another program made, with a whole name
	if err := os.Symlink("/tmp/a/f", filepath.Join(folder, "whole")); err != nil {
		t.Fatal(err)
	}
	for _, one := range []struct {
		script string
		stdout string
	}{
		{script: "mkdir -p a/b; echo hi > a/f; cat whole; rm -r a whole", stdout: "hi\n"},
		{script: "mkdir -p a/b; echo hi > a/f; ln -s /tmp/a/f a/b/l; cat a/b/l; readlink a/b/l", stdout: "hi\n../f\n"},
		{script: "ln -s /tmp/a here; ls here/; cat here/f; echo new > here/g; cat a/g", stdout: "b\nf\nhi\nnew\n"},
		{script: "mkdir /evs/plum; echo far > /evs/plum/x; ln -s /evs/plum far; echo $?; ln -s /etc/hosts out; echo $?; ln -s ../etc/hosts out; echo $?; ln -s a/../../x out; echo $?; ls", stdout: "1\n1\n1\n1\na\nhere\n"},
		{script: "mkdir /evs/plum/d; ln -s /evs/plum/x /evs/plum/d/l; cat /evs/plum/d/l; readlink /evs/plum/d/l", stdout: "far\n/evs/plum/x\n"},
		{script: "mv a/f /evs/plum/f; cat /evs/plum/f; ls a", stdout: "hi\nb\ng\n"},
		{script: "ln -s /tmp/two /tmp/one; ln -s /tmp/one /tmp/two; cat one; echo $?", stdout: "1\n"},
		{script: "cd /; echo x > y; echo $?; mkdir z; echo $?; ls", stdout: "1\n1\nevs\ntmp\n"},
	} {
		stdout, stderr, _, err := reachRun(t, files, nil, one.script)
		if err != nil || stdout != one.stdout {
			t.Errorf("%s\ngot %q, want %q\nsaid %q, %v", one.script, stdout, one.stdout, stderr, err)
		}
	}
}

// Files that refuse each change in words of their own.
type adaFiles struct {
	*MemoryFiles
}

func (self *adaFiles) Open(ctx context.Context, name string, flag int) (File, error) {
	if flag != os.O_RDONLY {
		return nil, &Refusal{Text: "Ada alone changes it"}
	}
	return self.MemoryFiles.Open(ctx, name, flag)
}

func (*adaFiles) Remove(context.Context, string) error {
	return &Refusal{Text: "Ada alone changes it"}
}

// A change that is refused where a link leads fails as it does by the whole name, and in the same words.
func TestARefusalBehindALinkIsOne(t *testing.T) {
	files, folder := reachFiles(t)
	kept := &adaFiles{NewMemoryFiles(DefaultSettings(), time.Now)}
	if err := kept.Mkdir(t.Context(), "/plum"); err != nil {
		t.Fatal(err)
	}
	files = NewTreeFiles(DefaultSettings(), map[string]Files{"tmp": files.(*TreeFiles).nameFiles["tmp"], "evs": kept}, time.Now)
	if err := os.Symlink("../evs/plum", filepath.Join(folder, "far")); err != nil {
		t.Fatal(err)
	}
	for _, script := range []string{"echo one > %s/x", "cp a/f %s/x", "tee %s/x < a/f"} {
		by := func(name string) (string, string) {
			stdout, stderr, _, err := reachRun(t, files, nil, "mkdir -p a; echo hi > a/f; "+strings.ReplaceAll(script, "%s", name)+"; echo $?")
			if err != nil {
				t.Fatal(err)
			}
			return stdout, strings.ReplaceAll(stderr, name, "there")
		}
		wholeOut, wholeErr := by("/evs/plum")
		linkOut, linkErr := by("far")
		if linkOut != wholeOut || linkErr != wholeErr || strings.HasSuffix(linkOut, "0\n") || !strings.Contains(linkErr, "Ada alone changes it") {
			t.Errorf("%s: by the link %q %q, by the whole name %q %q", script, linkOut, linkErr, wholeOut, wholeErr)
		}
	}
}

// The folder may be one that others of the computer read, so what a script makes there is the person's alone. A link has
// the mode that Linux gives each, which a Mac doesn't.
func TestWhatAScriptMakesInALocalFolderIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no modes")
	}
	local, err := NewLocalFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	files := NewTreeFiles(DefaultSettings(), map[string]Files{"tmp": local}, time.Now)
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	script := "cd /tmp; echo a > f; mkdir d; ln -s f l; stat -c '%A %n' f d l; ls -l | tail -n 3 | cut -c1-10; chmod 644 f; stat -c %a f"
	want := "-rw------- f\ndrwx------ d\nlrwxrwxrwx l\ndrwx------\n-rw-------\nlrwxrwxrwx\n644\n"
	if _, err := Run(t.Context(), &Args{Files: files, Dir: "/tmp", Now: time.Now, Stdout: stdout, Stderr: stderr}, script); err != nil || stdout.String() != want || stderr.Len() != 0 {
		t.Errorf("printed %q\n   want %q\nsaid %q, %v", stdout, want, stderr, err)
	}
}
