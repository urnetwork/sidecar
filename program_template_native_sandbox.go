//go:build !ios_extension && !sidecar_http

// A template's checkout in the agents' container (DESIGN-COMPUTE §41.10, §41.29). Each install and each run has a new
// directory there, removed as it closes. A run's agent has one of its own that holds its tree alone, and the checks go
// on in a new one after each of its attempts, since its commands are root's there and can write to any that stands:
//
//	bin     the commands an archive pins, first on every check's PATH and on nothing else's. A tool of the enclave's
//	        image comes before them, from its own folder under tools
//	tools   the artifacts they come from, unpacked by the daemon, never by the container
//	tree    the checkout an agent works in and an install's files are read back from
//	check   a copy of one tree for one check, gone with it, so nothing a check writes is a change of the repository's
//	fix     such a copy for one tool's own fixes, whose files are read back before it goes
//	room    one measured agent's own tree, home and scratch (program_template_eval_room.go)
//	seed    the home every such room gets a copy of
//
// The daemon decides which command runs, with which environment and in which copy. What comes back is bytes: the check's
// report and its exit code, read outside the container.
package sidecar

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"os/exec"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

// One checkout's directory in the agents' container. One caller at a time.
type programTemplateSandbox struct {
	container  HarnessContainer
	clock      Clock
	settings   *ProgramSettings
	root       string
	searchPath string
	made       bool
	closed     bool
	checks     int
	// The folders under the root that hold a tool of the enclave's image each, and of these the last check's, what it
	// needs first (program_template_native_image.go).
	imaged  []string
	checked []string

	// guards rooms and seeded, and the making of the directory where rooms are opened at the same time
	roomLock sync.Mutex
	rooms    int
	// Whether the rooms' home is taken (program_template_eval_room.go).
	seeded bool
}

// What one program in the container is started with.
type programTemplateCommand struct {
	// Under the sandbox's root, "" for the root itself.
	dir   string
	argv  []string
	env   map[string]string
	stdin io.Reader
	// Set, it takes the output as it comes; else the outcome holds up to limit bytes. What the program writes to its
	// error stream is dropped: it may quote the repository, and no reader takes a finding from it.
	stdout io.Writer
	limit  int
	// One of a check's own: it finds the pinned commands before any other, and what it leaves running ends with it. The
	// daemon's own commands never come from the pinned ones' folder.
	check bool
	// The measured agent's room it runs in, with the room's own directory and environment, nil for the checkout's.
	room *programTemplateRoom
}

// A sandbox of its own directory. Nothing is made in the container before the first use.
func newProgramTemplateSandbox(container HarnessContainer, clock Clock, settings *ProgramSettings, searchPath string) *programTemplateSandbox {
	if searchPath == "" {
		searchPath = DefaultEnclaveContainerSettings().ExecSearchPath
	}
	return &programTemplateSandbox{container: container, clock: clockOrReal(clock), settings: settings, searchPath: searchPath,
		root: templateSandboxRoot(settings)}
}

// A directory of the container's that nothing has been told of yet.
func templateSandboxRoot(settings *ProgramSettings) string {
	return path.Join(settings.TemplateWorkDirectory, "ur-template-"+NewId().String())
}

// Goes on in a new directory, and removes the one it had with all it held. No room is open in it.
func (self *programTemplateSandbox) renew(ctx context.Context) error {
	if err := self.remove(ctx, ""); err != nil {
		return err
	}
	self.root, self.made, self.seeded = templateSandboxRoot(self.settings), false, false
	self.imaged, self.checked = nil, nil
	return nil
}

// The checkout as the container names it.
func (self *programTemplateSandbox) folder() string {
	return path.Join(self.root, "tree")
}

// Runs one program to its end, within ctx's deadline or the first run's. A stopped or lost process is an error, and an
// exit code is an answer.
func (self *programTemplateSandbox) exec(ctx context.Context, command *programTemplateCommand) (*harnessEnclaveProcessOutcome, error) {
	if self.closed || self.container == nil {
		return nil, ErrProgramTemplateUnavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	timeout := self.settings.TemplateInstallTimeout
	if deadline, ok := ctx.Deadline(); ok {
		// a context's deadline is the machine's own time
		timeout = deadline.Sub(RealClock{}.Now())
	}
	searchPath := self.searchPath
	if command.check {
		searchPath = self.checkSearchPath()
	}
	env := []string{"PATH=" + searchPath, "HOME=" + path.Join(self.root, "home"), "TMPDIR=" + path.Join(self.root, "tmp")}
	for _, name := range slices.Sorted(maps.Keys(command.env)) {
		env = append(env, name+"="+command.env[name])
	}
	process := &harnessEnclaveProcess{stop: make(chan struct{}), completed: make(chan struct{}),
		stdout: harnessEnclaveStream{byteCount: command.limit}}
	spec := &EnclaveContainerExec{User: "root", Argv: command.argv, Env: env, Dir: path.Join(self.root, command.dir), Stdin: command.stdin, Stdout: &process.stdout, Stderr: &process.stderr}
	if command.room != nil {
		spec.Argv, spec.Env, spec.Dir = command.room.argv(command.argv), command.room.env, self.root
	}
	if !self.made {
		spec.Dir = ""
	}
	if command.stdout != nil {
		spec.Stdout = command.stdout
	}
	started, err := self.container.Exec(ctx, spec)
	if err != nil {
		return nil, templatePassing(err, "The agents' container is not running.")
	}
	go process.own(started, self.clock)
	outcome, err := process.wait(ctx, self.clock, timeout, self.settings.TemplateStopTimeout)
	if err != nil {
		return nil, err
	}
	if outcome.timedOut {
		return nil, context.DeadlineExceeded
	}
	if command.check {
		if err := started.Kill(); err != nil {
			return nil, err
		}
	}
	return outcome, nil
}

// Runs one of the container's own programs, which must succeed.
func (self *programTemplateSandbox) must(ctx context.Context, command *programTemplateCommand) (*harnessEnclaveProcessOutcome, error) {
	outcome, err := self.exec(ctx, command)
	if err != nil {
		return nil, err
	}
	if outcome.exitCode != 0 {
		// its words may name the repository's files, so they stay out of the reason
		return nil, templatePassing(fmt.Errorf("%s ended with %d", command.argv[0], outcome.exitCode), "The agents' container could not hold the checkout.")
	}
	return outcome, nil
}

// Makes the sandbox's directory, readable by its owner alone.
func (self *programTemplateSandbox) make(ctx context.Context) error {
	if self.made {
		return nil
	}
	dirs := []string{"mkdir", "-m", "700", "--", self.root}
	for _, name := range []string{"bin", "tools", "home", "tmp"} {
		dirs = append(dirs, path.Join(self.root, name))
	}
	if _, err := self.must(ctx, &programTemplateCommand{argv: dirs}); err != nil {
		return err
	}
	self.made = true
	return nil
}

// Streams an archive the daemon wrote into a directory of the sandbox.
func (self *programTemplateSandbox) unpack(ctx context.Context, dir string, write func(*tar.Writer) error) error {
	if err := self.make(ctx); err != nil {
		return err
	}
	reader, writer := io.Pipe()
	wrote := make(chan error, 1)
	go func() {
		archive := tar.NewWriter(writer)
		err := write(archive)
		if err == nil {
			err = archive.Close()
		}
		writer.CloseWithError(err)
		wrote <- err
	}()
	_, err := self.must(ctx, &programTemplateCommand{argv: []string{"tar", "-xf", "-", "-C", path.Join(self.root, dir)}, stdin: reader})
	reader.CloseWithError(io.ErrClosedPipe)
	if writeErr := <-wrote; writeErr != nil && !errors.Is(writeErr, io.ErrClosedPipe) {
		return writeErr
	}
	return err
}

// Removes a name under the sandbox's root and all it holds, "" for the root itself.
func (self *programTemplateSandbox) remove(ctx context.Context, name string) error {
	if !self.made {
		return nil
	}
	_, err := self.must(ctx, &programTemplateCommand{argv: []string{"rm", "-rf", "--", path.Join(self.root, name)}})
	return err
}

// Writes a tree into a new directory: each text a file, with the mode the repository has for it. A link stays one only
// where its text is still the link the base holds. Any earlier directory of that name goes first.
func (self *programTemplateSandbox) writeTree(ctx context.Context, name string, tree map[string]string, base *programTemplateTree) error {
	if !templateGuestPaths(tree) {
		return ErrProgramInvalid
	}
	if err := self.make(ctx); err != nil {
		return err
	}
	if err := self.remove(ctx, name); err != nil {
		return err
	}
	if _, err := self.must(ctx, &programTemplateCommand{argv: []string{"mkdir", "--", path.Join(self.root, name)}}); err != nil {
		return err
	}
	return self.unpack(ctx, name, func(archive *tar.Writer) error {
		made := map[string]bool{}
		for _, file := range slices.Sorted(maps.Keys(tree)) {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := templateArchiveParents(archive, file, made); err != nil {
				return err
			}
			text := tree[file]
			header := &tar.Header{Typeflag: tar.TypeReg, Name: file, Size: int64(len(text)), Mode: 0o644, ModTime: time.Unix(0, 0)}
			if base != nil {
				if entry, ok := base.entries[file]; ok {
					switch {
					case entry.CanonMode == EvsGitModeExecutable:
						header.Mode = 0o755
					case entry.CanonMode == EvsGitModeSymlink && gitBlobOid([]byte(text)) == entry.Oid:
						header.Typeflag, header.Linkname, header.Size, header.Mode = tar.TypeSymlink, text, 0, 0o777
					}
				}
			}
			if err := archive.WriteHeader(header); err != nil {
				return err
			}
			if header.Typeflag == tar.TypeSymlink {
				continue
			}
			if _, err := io.WriteString(archive, text); err != nil {
				return err
			}
		}
		return nil
	})
}

// Writes each directory above name once.
func templateArchiveParents(archive *tar.Writer, name string, made map[string]bool) error {
	for i, r := range name {
		if r != '/' || made[name[:i]] {
			continue
		}
		made[name[:i]] = true
		if err := archive.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: name[:i] + "/", Mode: 0o755, ModTime: time.Unix(0, 0)}); err != nil {
			return err
		}
	}
	return nil
}

// Reads a directory of the sandbox back whole, .git aside: a link as its target's text, any other kind of file, a path
// the checks can't take or too much of it refused. The container packs it and the daemon alone reads the archive.
func (self *programTemplateSandbox) readTree(ctx context.Context, name string) (map[string]string, error) {
	return self.readTreeWithout(ctx, name, nil)
}

// readTree without the files that left names, which count toward no bound either.
func (self *programTemplateSandbox) readTreeWithout(ctx context.Context, name string, left func(file string) bool) (map[string]string, error) {
	reader, writer := io.Pipe()
	type result struct {
		tree map[string]string
		err  error
	}
	read := make(chan result, 1)
	go func() {
		tree, err := templateReadArchive(reader, self.settings, left)
		// the rest is taken and dropped, so a full pipe never holds the container's program
		if err == nil {
			_, err = io.Copy(io.Discard, reader)
		}
		reader.CloseWithError(err)
		read <- result{tree: tree, err: err}
	}()
	_, err := self.must(ctx, &programTemplateCommand{dir: name, argv: []string{"tar", "-cf", "-", "--exclude=./.git", "."}, stdout: writer})
	writer.Close()
	answer := <-read
	if answer.err != nil {
		return nil, answer.err
	}
	if err != nil {
		return nil, err
	}
	return answer.tree, nil
}

// One tree from an archive the container wrote, within the settings' bounds. left names the files to pass over, nil for
// none.
func templateReadArchive(reader io.Reader, settings *ProgramSettings, left func(file string) bool) (map[string]string, error) {
	tree := map[string]string{}
	remaining := settings.TemplateTreeMaxByteCount
	archive := tar.NewReader(reader)
	for {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: the checkout's archive does not read", ErrProgramInvalid)
		}
		name := strings.TrimSuffix(strings.TrimPrefix(header.Name, "./"), "/")
		if header.Typeflag == tar.TypeDir {
			continue
		}
		if left != nil && left(name) {
			continue
		}
		if !templatePath(name) {
			return nil, templateRefusal(nil, "The checkout has a file that a template's checks can't take: %s.", templateDeliveryLine(name, 200))
		}
		if settings.TemplateTreeFileMaxCount <= len(tree) {
			return nil, templateRefusal(nil, "The checkout has more than %d files, the most a template reads: %s is past it.", settings.TemplateTreeFileMaxCount, templateDeliveryLine(name, 200))
		}
		if _, ok := tree[name]; ok {
			return nil, ErrProgramInvalid
		}
		switch header.Typeflag {
		case tar.TypeSymlink:
			tree[name] = header.Linkname
		case tar.TypeReg:
			if remaining < header.Size {
				return nil, templateRefusal(nil, "The checkout is larger than %d MB, the most a template reads: %s is past it.", settings.TemplateTreeMaxByteCount/1024/1024, templateDeliveryLine(name, 200))
			}
			remaining -= header.Size
			var text strings.Builder
			if _, err := io.Copy(&text, archive); err != nil {
				return nil, fmt.Errorf("%w: the checkout's archive does not read", ErrProgramInvalid)
			}
			tree[name] = text.String()
		default:
			return nil, templateRefusal(nil, "The checkout has a file that a template's checks can't take: %s.", templateDeliveryLine(name, 200))
		}
	}
	return tree, nil
}

// The files a check's tool writes its report to instead of its output: one path, or a pattern of find's for a tool that
// writes one for each suite. Both empty for a tool that prints it.
func templateCheckReport(check *ProgramTemplateCheck) (file string, pattern string) {
	if check.Report != "" {
		return check.Report, ""
	}
	switch check.Tool {
	case "StrykerJS":
		return "reports/mutation/mutation.json", ""
	case "PIT":
		return "", "*/reports/pitest/*mutations.xml"
	}
	for i, word := range check.Command {
		value, assigned := "", false
		switch {
		case strings.HasPrefix(word, "--output="):
			value, assigned = strings.TrimPrefix(word, "--output="), true
		case strings.HasPrefix(word, "--junitxml="):
			value, assigned = strings.TrimPrefix(word, "--junitxml="), true
		case (word == "--xunit-output" || word == "--report") && i+1 < len(check.Command):
			value, assigned = strings.TrimPrefix(check.Command[i+1], "sarif:"), true
		case word == "nextest":
			value, assigned = "target/nextest/ci/junit.xml", true
		}
		if assigned && templatePath(value) {
			return value, ""
		}
	}
	if len(check.Command) != 0 && path.Base(check.Command[0]) == "gradlew" {
		return "", "*/build/test-results/*/TEST-*.xml"
	}
	return "", ""
}

// Removes one copy of a tree, also where its command ran out of time, on time of its own.
func (self *programTemplateSandbox) dropCopy(ctx context.Context, dir string) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), self.settings.TemplateStopTimeout)
	defer cancel()
	return self.remove(cleanup, dir)
}

// Whether each command is there for a check in the copy at dir, exec's own error for one the enclave lacks.
func (self *programTemplateSandbox) holds(ctx context.Context, dir string, commands [][]string) error {
	asked := map[string]bool{}
	for _, command := range commands {
		if asked[command[0]] {
			continue
		}
		asked[command[0]] = true
		found, err := self.exec(ctx, &programTemplateCommand{dir: dir, check: true, argv: []string{"/bin/sh", "-c", `command -v -- "$1" >/dev/null`, "sh", command[0]}})
		if err != nil {
			return err
		}
		if found.exitCode != 0 {
			return &exec.Error{Name: command[0], Err: exec.ErrNotFound}
		}
	}
	return nil
}

// Runs one tool's fixing command on its own copy of the tree and answers the tree's files as it left them. A tool that
// leaves findings ends as a red check does, so its exit code says nothing: the checks say what its work is worth.
func (self *programTemplateSandbox) fix(ctx context.Context, tree map[string]string, base *programTemplateTree, command []string, env map[string]string) (left map[string]string, err error) {
	if len(command) == 0 {
		return nil, ErrProgramInvalid
	}
	self.checks++
	dir := fmt.Sprintf("fix-%d", self.checks)
	if err := self.writeTree(ctx, dir, tree, base); err != nil {
		return nil, err
	}
	defer func() {
		if removeErr := self.dropCopy(ctx, dir); err == nil {
			err = removeErr
		}
	}()
	if err := self.holds(ctx, dir, [][]string{command}); err != nil {
		return nil, err
	}
	if _, err := self.exec(ctx, &programTemplateCommand{dir: dir, argv: slices.Clone(command), env: env, check: true}); err != nil {
		return nil, err
	}
	// a cache, a build and any other file a tool makes is none of its fix
	return self.readTreeWithout(ctx, dir, func(file string) bool {
		_, given := tree[file]
		return !given
	})
}

// Runs one check on its own copy of the tree and answers its report and exit code. A report the repository itself holds
// is not in the copy, so what is read is this run's. A command the enclave lacks answers exec's own error for it.
func (self *programTemplateSandbox) check(ctx context.Context, tree map[string]string, base *programTemplateTree, check ProgramTemplateCheck, env map[string]string) (data []byte, exit int, err error) {
	if len(check.Command) == 0 {
		return nil, 0, ErrProgramInvalid
	}
	file, pattern := templateCheckReport(&check)
	copied := maps.Clone(tree)
	maps.DeleteFunc(copied, func(name string, _ string) bool {
		matched := false
		if pattern != "" {
			matched = templateReportMatches(pattern, name)
		}
		return name == file || matched
	})
	self.checks++
	dir := fmt.Sprintf("check-%d", self.checks)
	defer func() { data = templateRelativeReport(data, path.Join(self.root, dir)) }()
	if err := self.writeTree(ctx, dir, copied, base); err != nil {
		return nil, 0, err
	}
	defer func() {
		if removeErr := self.dropCopy(ctx, dir); err == nil {
			err = removeErr
		}
	}()
	if err := self.holds(ctx, dir, slices.Concat(check.Setup, [][]string{check.Command})); err != nil {
		return nil, 0, err
	}
	if file != "" && path.Dir(file) != "." {
		if _, err := self.must(ctx, &programTemplateCommand{dir: dir, argv: []string{"mkdir", "-p", "--", path.Dir(file)}}); err != nil {
			return nil, 0, err
		}
	}
	limit := self.settings.TemplateOutputMaxByteCount
	for _, command := range check.Setup {
		// the row's own commands before the one whose output is read (§41.16); one that fails left nothing to read
		outcome, err := self.exec(ctx, &programTemplateCommand{dir: dir, argv: slices.Clone(command), env: env, limit: limit, check: true})
		if err != nil {
			return nil, 0, err
		}
		if outcome.exitCode != 0 {
			return nil, 0, errTemplateReport
		}
	}
	outcome, err := self.exec(ctx, &programTemplateCommand{dir: dir, argv: slices.Clone(check.Command), env: env, limit: limit, check: true})
	if err != nil {
		return nil, 0, err
	}
	switch {
	case file != "":
		return self.report(ctx, &programTemplateCommand{dir: dir, argv: []string{"cat", "--", file}, limit: limit}, outcome.exitCode)
	case pattern != "":
		return self.reports(ctx, dir, pattern, outcome.exitCode)
	case outcome.stdoutTruncated:
		return nil, 0, errTemplateReport
	}
	return []byte(outcome.stdout), outcome.exitCode, nil
}

// A check's report with the names in it as the repository has them. ESLint, Ruff, staticcheck, SwiftLint, cargo and
// Vitest write whole paths, and each copy has a directory of its own: a finding that stands, or a test that passes,
// would have another name in every run. Swift's JSON writes each slash escaped.
func templateRelativeReport(data []byte, dir string) []byte {
	for _, slash := range []string{"/", `\/`} {
		root := strings.ReplaceAll(dir, "/", slash)
		if !bytes.Contains(data, []byte(root)) {
			continue
		}
		for _, name := range [][2]string{{"file:" + slash + slash + root + slash, ""}, {root + slash, ""}, {root, "."}} {
			data = bytes.ReplaceAll(data, []byte(name[0]), []byte(name[1]))
		}
	}
	return data
}

// Whether find's -path pattern, its stars any run of bytes, takes a file of the copy.
func templateReportMatches(pattern, name string) bool {
	rest := "./" + name
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(rest, parts[0]) {
		return false
	}
	rest = rest[len(parts[0]):]
	for _, part := range parts[1 : len(parts)-1] {
		_, after, ok := strings.Cut(rest, part)
		if !ok {
			return false
		}
		rest = after
	}
	return strings.HasSuffix(rest, parts[len(parts)-1])
}

// One report file whole. A tool that wrote none left no report, whatever it printed.
func (self *programTemplateSandbox) report(ctx context.Context, command *programTemplateCommand, exit int) ([]byte, int, error) {
	outcome, err := self.exec(ctx, command)
	if err != nil {
		return nil, 0, err
	}
	if outcome.exitCode != 0 || outcome.stdoutTruncated {
		return nil, 0, errTemplateReport
	}
	return []byte(outcome.stdout), exit, nil
}

// Every report the pattern finds, in the paths' order, as the elements of one: a tool of Gradle's writes a file for each
// module and suite, and one left out would hide what it says.
func (self *programTemplateSandbox) reports(ctx context.Context, dir, pattern string, exit int) ([]byte, int, error) {
	limit := self.settings.TemplateOutputMaxByteCount
	listed, _, err := self.report(ctx, &programTemplateCommand{dir: dir, argv: []string{"find", ".", "-type", "f", "-path", pattern, "-print0"}, limit: limit}, 0)
	if err != nil {
		return nil, 0, err
	}
	names := strings.Split(strings.TrimSuffix(string(listed), "\x00"), "\x00")
	slices.Sort(names)
	root := "testsuites"
	if strings.HasSuffix(pattern, "mutations.xml") {
		root = "mutations"
	}
	var whole bytes.Buffer
	whole.WriteString("<" + root + ">")
	for _, name := range names {
		if name == "" {
			// the tool wrote none
			return nil, 0, errTemplateReport
		}
		data, _, err := self.report(ctx, &programTemplateCommand{dir: dir, argv: []string{"cat", "--", name}, limit: limit}, 0)
		if err != nil {
			return nil, 0, err
		}
		element, err := templateReportElement(data, root)
		if err != nil {
			return nil, 0, err
		}
		if limit < whole.Len()+len(element) {
			return nil, 0, errTemplateReport
		}
		whole.Write(element)
	}
	whole.WriteString("</" + root + ">")
	return whole.Bytes(), exit, nil
}

// The part of one report that goes into the whole: a suite's element as it stands, or what a list of mutants holds.
func templateReportElement(data []byte, root string) ([]byte, error) {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	start, inner := int64(-1), int64(-1)
	depth := 0
	var element []byte
	for {
		at := decoder.InputOffset()
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errTemplateReport
		}
		switch token := token.(type) {
		case xml.StartElement:
			if depth == 0 {
				if element != nil || start >= 0 || root == "mutations" && token.Name.Local != root {
					return nil, errTemplateReport
				}
				start, inner = at, decoder.InputOffset()
			}
			depth++
		case xml.EndElement:
			depth--
			if depth != 0 {
				continue
			}
			if element = data[start:decoder.InputOffset()]; root == "mutations" {
				// an element written closed, <mutations/>, holds nothing
				element = data[inner:max(inner, at)]
			}
		}
	}
	if start < 0 || depth != 0 {
		return nil, errTemplateReport
	}
	return element, nil
}

// Removes the sandbox. It takes no caller's context, since a run that was stopped must leave nothing behind either.
func (self *programTemplateSandbox) Close() error {
	if self.closed {
		return nil
	}
	defer func() { self.closed = true }()
	if !self.made {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), max(self.settings.TemplateStopTimeout, time.Second))
	defer cancel()
	outcome, err := self.exec(ctx, &programTemplateCommand{argv: []string{"rm", "-rf", "--", self.root}})
	if err == nil && outcome.exitCode != 0 {
		err = fmt.Errorf("a template's checkout was not removed")
	}
	return err
}
