//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// One folder in the agents' container for one check or one agent (DESIGN-COMPUTE §§41.8, 41.19). It has a user of its
// own, a home and temporary files of its own, no network and no way to see the container's other folders: the agents
// share that container and work as its root, and one of them may hold the same repository with the change that a task
// asks for. The daemon, outside the container, fills it, reads it back and takes it away. Nothing in it is trusted.
package sidecar

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	templateGuestRoot = "/tmp/ur-template-"
	// users of the container's that no package has
	templateGuestUserFirst = 30_000
	templateGuestUserCount = 20_000
	// what a command may say beside its answer
	templateGuestErrorByteCount = 64 << 10
)

var errTemplateGuest = errors.New("the enclave's folder for a check could not be used")

// Two guests of one daemon never have the same user, so neither can touch the other's processes.
var templateGuestUsers atomic.Uint32

// Takes a mount namespace and a network of its own, puts an empty folder over each place that others use, and gives up
// root for the guest's user. The folder keeps its path.
const templateGuestEnter = `set -eu
dir=$1 ids=$2 work=$3; shift 3
mount -t tmpfs -o mode=0755 none /mnt
mkdir /mnt/guest
mount --bind "$dir" /mnt/guest
for place in /workspace /agents /root /home /srv /media /opt /run /var/tmp /tmp; do
    if [ -d "$place" ] && [ ! -L "$place" ]; then mount -t tmpfs -o mode=0755 none "$place"; fi
done
mkdir -p "$dir"
mount --bind /mnt/guest "$dir"
umount /mnt/guest
umount /mnt
cd "$work"
exec setpriv --reuid="$ids" --regid="$ids" --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all -- "$@"`

// One folder in the agents' container, in which a template's tools run.
type templateGuest struct {
	container HarnessContainer
	id        Id
	dir       string
	user      uint32

	lock   sync.Mutex
	closed bool
	tools  int
}

// Makes the folder. Its owner closes it.
func openTemplateGuest(ctx context.Context, container HarnessContainer) (*templateGuest, error) {
	if container == nil {
		return nil, ErrProgramTemplateUnavailable
	}
	id := NewId()
	guest := &templateGuest{
		container: container, id: id, dir: templateGuestRoot + hex.EncodeToString(id[:]),
		user: templateGuestUserFirst + templateGuestUsers.Add(1)%templateGuestUserCount,
	}
	// The outer folder is root's, so the guest can't give its own away. One guest is open at a time, so any other folder
	// was left by a daemon that ended.
	script := `set -eu
umask 077
rm -rf --one-file-system -- ` + templateGuestRoot + `*
mkdir -m 0711 "$1"
mkdir -m 0755 "$1/tools"
mkdir -m 0700 "$1/work" "$1/home" "$1/tmp"
chown "$2:$2" "$1/work" "$1/home" "$1/tmp"`
	if err := guest.root(ctx, script, nil); err != nil {
		guest.Close()
		return nil, err
	}
	return guest, nil
}

// The folder of the checked out files.
func (self *templateGuest) work() string { return path.Join(self.dir, "work") }

// Runs a fixed script of this file as the container's root, outside the guest's own view: $1 is the folder, $2 its user.
func (self *templateGuest) root(ctx context.Context, script string, stdin io.Reader, args ...string) error {
	argv := append([]string{"/bin/bash", "-c", script, "ur-template", self.dir, fmt.Sprint(self.user)}, args...)
	_, exit, err := self.run(ctx, &EnclaveContainerExec{User: "root", Argv: argv, Env: []string{"LC_ALL=C"}, Dir: "/", Stdin: stdin}, templateGuestErrorByteCount)
	if err != nil {
		return err
	}
	if exit != 0 {
		return errTemplateGuest
	}
	return nil
}

// A command as it runs in the guest: its environment is only what is named here.
func (self *templateGuest) enter(argv []string, env map[string]string, tools []string) *EnclaveContainerExec {
	search := "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	for _, tool := range slices.Backward(tools) {
		// the last laid down comes first
		search = path.Join(tool, "bin") + ":" + search
	}
	values := map[string]string{"HOME": path.Join(self.dir, "home"), "TMPDIR": path.Join(self.dir, "tmp"), "LC_ALL": "C.UTF-8"}
	maps.Copy(values, env)
	values["PATH"] = search
	list := []string{}
	for _, name := range slices.Sorted(maps.Keys(values)) {
		list = append(list, name+"="+values[name])
	}
	return &EnclaveContainerExec{
		User: "root", Dir: "/", Env: list,
		Argv: append([]string{"/usr/bin/unshare", "--mount", "--propagation", "private", "--net", "--", "/bin/bash", "-c", templateGuestEnter,
			"ur-template", self.dir, fmt.Sprint(self.user), self.work()}, argv...),
	}
}

// Keeps what fits and says so where more came.
type templateGuestOutput struct {
	limit  int
	buffer bytes.Buffer
	over   bool
}

// Keeps the output up to its limit and says afterwards whether there was more.
func (self *templateGuestOutput) Write(data []byte) (int, error) {
	keep := min(len(data), max(0, self.limit-self.buffer.Len()))
	self.buffer.Write(data[:keep])
	self.over = self.over || keep < len(data)
	return len(data), nil
}

// Runs one process to its end, or ends it and all it started with ctx. The answer is its output, whole or not at all.
func (self *templateGuest) run(ctx context.Context, spec *EnclaveContainerExec, limit int) ([]byte, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	stdout, stderr := &templateGuestOutput{limit: limit}, &templateGuestOutput{limit: templateGuestErrorByteCount}
	spec.Stderr = stderr
	if spec.Stdout == nil {
		spec.Stdout = stdout
	}
	process, err := self.container.Exec(ctx, spec)
	if err != nil {
		return nil, 0, err
	}
	type ending struct {
		exit int
		err  error
	}
	ended := make(chan ending, 1)
	go func() {
		exit, err := process.Wait()
		ended <- ending{exit: exit, err: err}
	}()
	select {
	case end := <-ended:
		if end.err != nil {
			return nil, 0, errTemplateGuest
		}
		if stdout.over {
			return nil, 0, errTemplateReport
		}
		return stdout.buffer.Bytes(), end.exit, nil
	case <-ctx.Done():
		killErr := process.Kill()
		<-ended
		if killErr != nil {
			return nil, 0, errors.Join(ctx.Err(), errTemplateGuest)
		}
		return nil, 0, ctx.Err()
	}
}

// Puts files into the work folder, links as they are, each under the guest's user.
func (self *templateGuest) put(ctx context.Context, files map[string]string, modes map[string]uint32, links map[string]string) error {
	reader, writer := io.Pipe()
	go func() {
		out := tar.NewWriter(writer)
		err := func() error {
			for _, name := range slices.Sorted(maps.Keys(files)) {
				header := &tar.Header{Typeflag: tar.TypeReg, Name: "./" + name, Size: int64(len(files[name])), Mode: 0o644}
				if modes[name] == EvsGitModeExecutable {
					header.Mode = 0o755
				}
				if err := out.WriteHeader(header); err != nil {
					return err
				}
				if _, err := io.WriteString(out, files[name]); err != nil {
					return err
				}
			}
			for _, name := range slices.Sorted(maps.Keys(links)) {
				if err := out.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: "./" + name, Linkname: links[name], Mode: 0o777}); err != nil {
					return err
				}
			}
			return out.Close()
		}()
		writer.CloseWithError(err)
	}()
	defer reader.Close()
	spec := self.enter([]string{"tar", "--extract", "--file=-", "--no-same-owner", "--no-same-permissions", "--delay-directory-restore"}, nil, nil)
	spec.Stdin = reader
	_, exit, err := self.run(ctx, spec, templateGuestErrorByteCount)
	if err != nil {
		return err
	}
	if exit != 0 {
		return errTemplateGuest
	}
	return nil
}

// Makes the work folder a repository of one commit: no remote and nothing that came later. It is dated the same in every
// guest.
func (self *templateGuest) commit(ctx context.Context) error {
	script := `set -eu
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_DATE='2000-01-01T00:00:00Z' GIT_COMMITTER_DATE='2000-01-01T00:00:00Z'
git init --quiet --initial-branch=main .
git -c core.hooksPath=/dev/null add --all --force -- .
git -c core.hooksPath=/dev/null -c user.name=Checks -c user.email=checks@localhost commit --quiet --no-verify --message=Base
[ "$(git rev-list --all --count)" = 1 ]
[ -z "$(git remote)" ]`
	_, exit, err := self.run(ctx, self.enter([]string{"/bin/bash", "-c", script}, nil, nil), templateGuestErrorByteCount)
	if err != nil {
		return err
	}
	if exit != 0 {
		return errTemplateGuest
	}
	return nil
}

// Every regular file in the work folder, without the guest's own .git. A link the tree had stays out, and anything else
// that isn't a file refuses the whole.
func (self *templateGuest) read(ctx context.Context, links map[string]string) (map[string]string, error) {
	reader, writer := io.Pipe()
	defer reader.Close()
	type result struct {
		files map[string]string
		err   error
	}
	parsed := make(chan result, 1)
	go func() {
		files, err := readTemplateGuestTar(reader, links)
		// what is left is read, so that tar can end
		io.Copy(io.Discard, reader)
		parsed <- result{files: files, err: err}
	}()
	spec := self.enter([]string{"tar", "--create", "--file=-", "--exclude=./.git", "."}, nil, nil)
	spec.Stdout = writer
	_, exit, err := self.run(ctx, spec, 0)
	writer.CloseWithError(err)
	read := <-parsed
	if err != nil {
		return nil, err
	}
	if exit != 0 {
		return nil, errTemplateGuest
	}
	return read.files, read.err
}

// The files of the guest's archive, by path. It refuses a link that isn't among links, and whatever is above a tree's
// limits.
func readTemplateGuestTar(reader io.Reader, links map[string]string) (map[string]string, error) {
	files, byteCount := map[string]string{}, int64(0)
	in := tar.NewReader(reader)
	for {
		header, err := in.Next()
		if err == io.EOF {
			return files, nil
		}
		if err != nil {
			return nil, errTemplateGuest
		}
		name := strings.TrimSuffix(strings.TrimPrefix(header.Name, "./"), "/")
		switch header.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeSymlink:
			if target, ok := links[name]; ok && target == header.Linkname {
				continue
			}
			return nil, errTemplateGuest
		case tar.TypeReg:
		default:
			return nil, errTemplateGuest
		}
		if _, exists := files[name]; exists || !templatePath(name) || links[name] != "" || len(files) >= templateTreeFileCount {
			return nil, errTemplateGuest
		}
		if byteCount += header.Size; byteCount > templateTreeByteCount {
			return nil, errTemplateGuest
		}
		content, err := io.ReadAll(in)
		if err != nil {
			return nil, errTemplateGuest
		}
		files[name] = string(content)
	}
}

// The files git doesn't ignore, by the guest's own rules. It only leaves out what a check wrote for itself, such as a
// cache: a guest that hides a file here hides it from its own proposal.
func (self *templateGuest) kept(ctx context.Context) (map[string]bool, error) {
	spec := self.enter([]string{"git", "-c", "core.fsmonitor=false", "-c", "core.quotePath=false", "ls-files", "-z", "--cached", "--others", "--exclude-standard"}, map[string]string{"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}, nil)
	out, exit, err := self.run(ctx, spec, templateTreeFileCount*256)
	if err != nil {
		return nil, err
	}
	if exit != 0 {
		return nil, errTemplateGuest
	}
	kept := map[string]bool{}
	for name := range strings.SplitSeq(string(out), "\x00") {
		if name != "" {
			kept[name] = true
		}
	}
	return kept, nil
}

// Lays a check's tools down from the image's verified bytes, for this guest alone. The answer is their folders, and drop
// takes them away.
func (self *templateGuest) lay(ctx context.Context, stack []*templateTool, open templateToolOpener, limit int64) (folders []string, drop func(), err error) {
	drop = func() {
		cleanup := context.WithoutCancel(ctx)
		for _, folder := range folders {
			self.root(cleanup, `rm -rf --one-file-system -- "$3"`, nil, folder)
		}
	}
	for _, tool := range stack {
		self.lock.Lock()
		self.tools++
		folder := path.Join(self.dir, "tools", fmt.Sprint(self.tools))
		self.lock.Unlock()
		source, err := open(tool)
		if err != nil {
			drop()
			return nil, nil, err
		}
		folders = append(folders, folder)
		content := newTemplateToolReader(source, tool.Sha256, limit)
		// root's own, which the guest reads and runs but can't change
		err = self.root(ctx, `set -eu
umask 022
mkdir "$3"
tar --extract --file=- --directory="$3" --no-same-owner
cat >/dev/null
[ -d "$3/bin" ]`, content, folder)
		closeErr := content.Close()
		if err != nil || closeErr != nil || !content.whole {
			drop()
			return nil, nil, errors.Join(ErrProgramInvalid, err)
		}
	}
	return folders, drop, nil
}

// Runs a check's own command and answers its report: what it printed, or the file that its tool writes. A report left
// over from before never counts, and none of it stays in the checkout.
func (self *templateGuest) check(ctx context.Context, argv []string, env map[string]string, folders []string, report string, limit int) ([]byte, int, error) {
	if report == "" {
		output, exit, err := self.run(ctx, self.enter(argv, env, folders), limit)
		return self.named(output), exit, err
	}
	drop := func(ctx context.Context) error {
		_, exit, err := self.run(ctx, self.enter([]string{"rm", "-rf", "--", report}, nil, nil), 0)
		if err == nil && exit != 0 {
			err = errTemplateGuest
		}
		return err
	}
	if err := drop(ctx); err != nil {
		return nil, 0, err
	}
	// what it prints beside its report is for nobody
	spec := self.enter(argv, env, folders)
	spec.Stdout = io.Discard
	_, exit, err := self.run(ctx, spec, 0)
	if err != nil {
		return nil, 0, err
	}
	data, readExit, err := self.run(ctx, self.enter([]string{"cat", "--", report}, nil, nil), limit)
	if err != nil {
		return nil, 0, err
	}
	if readExit != 0 {
		return nil, 0, errTemplateReport
	}
	return self.named(data), exit, drop(ctx)
}

// A report with the checkout's files by their paths in it. Some tools write absolute paths, and each guest's folder has a
// random name, so that a finding or a test of the unchanged tree would never be found again in the changed one's report.
func (self *templateGuest) named(report []byte) []byte {
	report = bytes.ReplaceAll(report, []byte(self.work()+"/"), nil)
	return bytes.ReplaceAll(report, []byte(self.dir), []byte("/guest"))
}

// Ends whatever of the guest's still runs and removes the folder. Safe to call again.
func (self *templateGuest) Close() error {
	self.lock.Lock()
	closed := self.closed
	self.closed = true
	self.lock.Unlock()
	if closed {
		return nil
	}
	return self.root(context.Background(), `for process in /proc/[0-9]*; do
    if [ "$(stat -c %u "$process" 2>/dev/null)" = "$2" ]; then kill -KILL "${process#/proc/}" 2>/dev/null || true; fi
done
rm -rf --one-file-system -- "$1"`, nil)
}
