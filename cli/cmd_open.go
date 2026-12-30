// Open a file from a terminal. A model invoking ur uses the card-only
// Harness command. Only a person's controlling terminal can run an editor.
package cli

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
)

// Register confirmed control calls separately from MCP's name search.
func init() {
	registerUrCommand(&urCommand{name: "open", summary: "open a file by path or description", usage: "  ur open <words>... [--network=<network>] [--host=<host>]", run: runUrOpen})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		devices, ok := target.(urDevicesTarget)
		if !ok || devices.devicesDaemon() == nil {
			return nil
		}
		return sidecar.DaemonFileEditorMethods(devices.devicesDaemon().Sidecars)
	})
}

// UI state for one editor, never a reusable credential.
type urFileEditor struct {
	console   bool
	host      string
	tty       urTty
	call      func(context.Context, string, *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error)
	opened    *sidecar.FileEditorResult
	selection sidecar.FileOpenArgs
	// Drops the text the console keeps for its prompt, nil outside the console and once it is gone.
	clear func(context.Context) error
	// The last line said. The console paints over the terminal as it comes back, so it shows the line itself.
	said string
	// What this editor gave the daemon to keep.
	given urFileGiven
	// The daemon did not take the newest of it.
	unkept atomic.Bool
	// The file opened again as something this edit does not go on from. That does not change back, and each opening is
	// told in the file's record, so it is not opened once more.
	apart bool
	// No clean editor opens the file again before then.
	reopenTime time.Time
}

// The texts an editor gave as the person's draft since the last one the daemon said it took, by checksum. Any of them
// may be the draft it holds, since an answer can be lost.
type urFileGiven struct {
	stateLock sync.Mutex
	sums      [][sha256.Size]byte
}

// Notes text before it is sent.
func (self *urFileGiven) add(text string) {
	sum := sha256.Sum256([]byte(text))
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !slices.Contains(self.sums, sum) {
		self.sums = append(self.sums, sum)
	}
}

// The daemon said text is the draft now.
func (self *urFileGiven) took(text string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sums = [][sha256.Size]byte{sha256.Sum256([]byte(text))}
}

// Whether text may be what this editor gave last.
func (self *urFileGiven) holds(text string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Contains(self.sums, sha256.Sum256([]byte(text)))
}

// Seals text as the person's draft in session.
func (self *urFileEditor) draft(ctx context.Context, session, text string) error {
	self.given.add(text)
	_, err := self.call(ctx, "files.draft", &sidecar.FileEditorCall{SessionId: session, Text: text})
	self.unkept.Store(err != nil)
	if err == nil {
		self.given.took(text)
	}
	return err
}

// Tells the person how the edit ended.
func (self *urFileEditor) say(line string) {
	self.said = line
	if !self.console {
		fmt.Fprintln(self.tty, urSearchSafe(line))
	}
}

// The person's own calls on the daemon's editor in one network.
func (self *urCli) fileEditorCall(network string) func(context.Context, string, *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
	return func(ctx context.Context, method string, args *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
		args.Network = network
		var answer sidecar.FileEditorAnswer
		if err := self.callDaemon(ctx, method, args, true, &answer); err != nil {
			return nil, err
		}
		return &answer, nil
	}
}

// Only the controlling terminal, never redirected input, makes a selection.
func runUrOpen(ctx context.Context, cli *urCli, options docopt.Opts) error {
	tty, err := cli.openTty()
	if err != nil {
		return errUrNoTty
	}
	defer tty.Close()
	editor := &urFileEditor{tty: tty, host: urOptionString(options, "--host"), call: cli.fileEditorCall(urOptionString(options, "--network"))}
	words := strings.TrimSpace(strings.Join(urOptionStrings(options, "<words>"), " "))
	if words == "" {
		return errors.New("name a file to open")
	}
	var cwd string
	if editor.host == "" {
		cwd, err = cli.cwd()
		if err != nil {
			return err
		}
	}
	card, err := editor.selectFile(ctx, cwd, words)
	if err != nil {
		return err
	}
	return editor.openCard(ctx, cli.getenv, card, sidecar.FileOpenArgs{Host: editor.host, Path: card.Path}, false)
}

// "Changed <when> by <who> on <device>", with what is known. Empty where nothing is.
func urFileChanged(when string, by string, writer string, device string) string {
	line := when
	switch by {
	case sidecar.FileChangedByYou:
		line += " by you"
	case sidecar.FileChangedByAgent, sidecar.FileChangedByPerson:
		line += " by " + writer
	}
	if by != "" && device != "" {
		line += " on " + device
	}
	if line = strings.TrimSpace(line); line == "" {
		return ""
	}
	return "Changed " + line
}

// What a save that conflicts says of who changed the file meanwhile. The person's own change is named as a merge names it
// (HarnessFile.Line): by the device it was made on, and as theirs where that is this one or has no name.
func urFileConflicted(result *sidecar.FileEditorResult) string {
	if result.ChangedBy != sidecar.FileChangedByYou {
		return urFileChanged("while you edited", result.ChangedBy, result.Writer, result.WriterDevice)
	}
	if result.WriterDevice == "" {
		return "Changed while you edited · your change"
	}
	return "Changed while you edited · " + result.WriterDevice + "'s change"
}

// The console presents the card and waits for Enter. At the shell the
// person's explicit selection is already the request to open it.
func (self *urFileEditor) openCard(ctx context.Context, getenv func(string) string, card *sidecar.FileCard, selection sidecar.FileOpenArgs, confirm bool) error {
	tty := self.tty
	// no editor shows an image or an archive, so the card itself has its Export (§39.14)
	exports := card.HandOver && card.Kind != ""
	if confirm {
		fmt.Fprintf(tty, "%s  %s  %d bytes\n", urSearchSafe(card.Name), urSearchSafe(card.Location), card.Size)
		timestamp := ""
		if card.ChangedSeconds != 0 {
			timestamp = time.Unix(card.ChangedSeconds, 0).Local().Format(time.RFC3339)
		}
		if line := urFileChanged(timestamp, card.ChangedBy, card.Writer, card.WriterDevice); line != "" {
			fmt.Fprintln(tty, urSearchSafe(line))
		}
		if card.Why != "" {
			// a lone match shows no list, whose lines say why each was found (T46)
			fmt.Fprintln(tty, urSearchSafe(card.Why))
		}
		for _, line := range strings.Split(card.Preview, "\n") {
			fmt.Fprintln(tty, urSearchSafe(line))
		}
		if card.ReadOnly != "" {
			fmt.Fprintln(tty, urSearchSafe(card.ReadOnly))
		}
		if len(card.DraftIds) > 0 {
			fmt.Fprintln(tty, "You have unsaved changes")
		}
		if card.OpenIn != "" {
			fmt.Fprintf(tty, "Open in %s on %s\n", urSearchSafe(card.OpenIn), urSearchSafe(card.OpenOn))
		}
		question := "Open %s? [Enter to open, Esc to the prompt] "
		if exports {
			question = "Export %s? [Enter to export, Esc to the prompt] "
		}
		line, err := self.ask(ctx, fmt.Sprintf(question, urSearchSafe(card.Path)))
		if err != nil || line != "" {
			return err
		}
	} else if exports {
		fmt.Fprintf(tty, "%s  %s\n", urSearchSafe(card.Name), urSearchSafe(card.ReadOnly))
	}
	selection.HandOver = exports
	args := &sidecar.FileEditorCall{FileOpenArgs: selection}
	if len(card.DraftIds) > 1 && !exports {
		index, err := self.askNumber(ctx, fmt.Sprintf("%d drafts. Open draft number ", len(card.DraftIds)), len(card.DraftIds))
		if err != nil {
			return err
		}
		args.DraftId = card.DraftIds[index]
	}
	reply, err := self.call(ctx, "files.open", args)
	if err != nil {
		return err
	}
	if reply.Editor == nil || reply.Editor.SessionId == "" {
		return errors.New("the editor is unavailable")
	}
	self.opened = reply.Editor
	self.selection = selection
	defer func() {
		self.call(context.WithoutCancel(ctx), "files.leave", &sidecar.FileEditorCall{SessionId: self.opened.SessionId})
	}()
	if exports {
		name, err := self.export(ctx)
		if name != "" {
			self.say("Exported to " + name)
		}
		return err
	}
	command := urFileCommand(getenv, exec.LookPath)
	if command == "" || self.opened.ReadOnly != "" {
		return self.builtin(ctx, self.opened.Text, "")
	}
	return self.external(ctx, command)
}

// Select a displayed one-based item, rejecting empty or hidden choices.
func (self *urFileEditor) askNumber(ctx context.Context, question string, count int) (int, error) {
	line, err := self.ask(ctx, question)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || n < 1 || n > count {
		return 0, errors.New("no file selected")
	}
	return n - 1, nil
}

// Lexical path normalization is only a request. The daemon checks root,
// enrollment, membership in the names index and current access.
func (self *urFileEditor) selectFile(ctx context.Context, cwd, words string) (*sidecar.FileCard, error) {
	candidate := words
	uri := strings.HasPrefix(words, urUrlScheme) || words == "/evs" || strings.HasPrefix(words, "/evs/")
	if !uri && self.host == "" {
		if !filepath.IsAbs(candidate) {
			candidate = filepath.Join(cwd, words)
		}
		candidate = filepath.ToSlash(filepath.Clean(candidate))
	}
	reply, err := self.call(ctx, "files.card", &sidecar.FileEditorCall{FileOpenArgs: sidecar.FileOpenArgs{Host: self.host, Path: candidate}})
	if !uri && self.host == "" && filepath.IsAbs(filepath.FromSlash(candidate)) && (err != nil || reply.Card == nil || len(reply.Card.Cards) == 0) {
		// a folder is known by its own path, and the person may stand in it through a link, or name the link itself
		folder, name := filepath.Split(filepath.FromSlash(candidate))
		if info, statErr := os.Stat(filepath.FromSlash(candidate)); statErr == nil && info.IsDir() {
			folder, name = filepath.FromSlash(candidate), ""
		}
		if folder, linkErr := filepath.EvalSymlinks(folder); linkErr == nil {
			if resolved := filepath.ToSlash(filepath.Join(folder, name)); resolved != candidate {
				reply, err = self.call(ctx, "files.card", &sidecar.FileEditorCall{FileOpenArgs: sidecar.FileOpenArgs{Host: self.host, Path: resolved}})
			}
		}
	}
	if !uri && !strings.ContainsAny(words, "/\\") && (err != nil || reply.Card == nil || len(reply.Card.Cards) == 0) {
		reply, err = self.call(ctx, "files.card", &sidecar.FileEditorCall{FileOpenArgs: sidecar.FileOpenArgs{Host: self.host, Query: words}})
	}
	if err != nil {
		return nil, err
	}
	return self.chooseCard(ctx, reply.Card)
}

// A candidate is never opened just because a tool or an agent named it.
func (self *urFileEditor) chooseCard(ctx context.Context, result *sidecar.FileCardResult) (*sidecar.FileCard, error) {
	if result == nil {
		return nil, errors.New("file cards unavailable")
	}
	for _, gap := range result.Coverage {
		fmt.Fprintln(self.tty, urSearchSafe(gap))
	}
	if len(result.Cards) == 0 {
		return nil, errors.New("no readable file found")
	}
	cards := result.Cards
	if len(cards) == 1 {
		return cards[0], nil
	}
	for i, card := range cards {
		fmt.Fprintf(self.tty, "%d. %s  %s\n", i+1, urSearchSafe(card.Path), urSearchSafe(card.Why))
	}
	if result.More > 0 {
		fmt.Fprintf(self.tty, "%d more. Narrow the search to see them.\n", result.More)
	}
	n, err := self.askNumber(ctx, "Open number ", len(cards))
	if err != nil {
		return nil, err
	}
	return cards[n], nil
}

// A terminal picks a configured editor or a system default. No fallback
// names a particular application on the person's behalf.
func urFileCommand(getenv func(string) string, look func(string) (string, error)) string {
	for _, key := range []string{"VISUAL", "EDITOR"} {
		if command := strings.TrimSpace(getenv(key)); command != "" {
			return command
		}
	}
	for _, command := range []string{"sensible-editor", "editor"} {
		if _, err := look(command); err == nil {
			return command
		}
	}
	return ""
}

// The program a command runs, which a file's card names: "code" of "/usr/local/bin/code --wait". No argument is told,
// nor the variables set before it.
func urFileCommandName(command string) string {
	for {
		command = strings.TrimSpace(command)
		word, rest, _ := strings.Cut(command, " ")
		if quote := command[:min(1, len(command))]; quote == `"` || quote == "'" {
			word, rest, _ = strings.Cut(command[1:], quote)
		} else if strings.Contains(word, "=") {
			command = rest
			continue
		}
		name := path.Base(strings.ReplaceAll(word, `\`, "/"))
		if name == "." || name == "/" {
			return ""
		}
		return strings.TrimSuffix(name, ".exe")
	}
}

// Windows verifies the protected current-user ACL on a daemon-created
// copy before handing its path to another process.
var urVerifyEditorCopy func(string) error

// After the editor returns, refuse symlinks, paths which escaped the
// private directory and invalid or oversized replacements.
func urReadEditorCopy(dir, name string, limit int) (string, error) {
	if name != filepath.Base(name) || !filepath.IsLocal(name) || name == "." {
		return "", sidecar.ErrFileEditorReadOnly
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() {
		return "", sidecar.ErrFileEditorReadOnly
	}
	f, err := root.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	pinned, err := f.Stat()
	if err != nil || !os.SameFile(info, pinned) {
		return "", sidecar.ErrFileVersionChanged
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return "", err
	}
	if len(data) > limit || !utf8.Valid(data) || strings.ContainsRune(string(data), 0) {
		return "", sidecar.ErrFileEditorReadOnly
	}
	text := strings.TrimPrefix(string(data), "\ufeff")
	return strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(text), nil
}

// A workspace is opened under an agent id with a relative file name.
// The daemon must supply a canonical absolute path for that exact name.
func (self *urFileEditor) inPlace(name string) bool {
	if self.host != "" || self.selection.Host != "" || self.opened.State != "opened" {
		return false
	}
	local := filepath.FromSlash(self.opened.Path)
	if self.selection.AgentId == "" || filepath.IsAbs(local) {
		// a folder's file has the same path in every session
		return filepath.IsAbs(local) && (name == "" || name == self.opened.Path)
	}
	if !filepath.IsLocal(local) || filepath.Clean(local) != local || local == "." || strings.ContainsAny(local, ":") {
		return false
	}
	if name == "" {
		return true
	}
	absolute := filepath.FromSlash(name)
	return filepath.IsAbs(absolute) && filepath.Clean(absolute) == absolute && strings.HasSuffix(filepath.ToSlash(absolute), "/"+filepath.ToSlash(local))
}

// The saved file stays on disk. Review starts a normal edit against that
// version. A draft, if requested, goes to the person's own sealed store.
func (self *urFileEditor) displaced(ctx context.Context, result *sidecar.FileEditorResult) error {
	fmt.Fprintln(self.tty, "Changed while you edited. Your save replaced a write from a connected harness.")
	if result.ReadOnly != "" {
		fmt.Fprintln(self.tty, "Check file history. This version cannot be recovered here.")
		return nil
	}
	line, err := self.ask(ctx, "Review their version (r), keep it as a draft (d), or keep the current file (Enter) ")
	if err != nil {
		return err
	}
	switch line {
	case "r":
		self.opened.State, self.opened.Version = result.State, result.Version
		return self.builtin(ctx, result.Text, "")
	case "d":
		return self.draft(ctx, self.opened.SessionId, result.Text)
	}
	return nil
}

// The one name a private copy of a file has in its folder, false for a name that is no plain one.
func urFileCopyName(target string) (string, bool) {
	name := path.Base(target)
	return name, name != "." && filepath.IsLocal(name) && name == filepath.Base(name) && !strings.ContainsAny(name, "\\:")
}

// Opens the file again where the daemon no longer knows this editor, as after it restarted. The edit goes on only from
// the version it began on. Over a later one a save would take back what changed since, so the text stays here then. So
// it does where the file opens with a draft this editor did not give: another device or window of the person's made that
// one, and a draft written over it would lose it.
func (self *urFileEditor) reattach(ctx context.Context) bool {
	if self.apart {
		return false
	}
	current := self.opened
	answer, err := self.call(ctx, "files.status", &sidecar.FileEditorCall{SessionId: current.SessionId})
	if err == nil && answer != nil && answer.Editor != nil || err != nil && strings.Contains(err.Error(), sidecar.ErrFileEditorBusy.Error()) {
		// the daemon has the editor, or still works on the last draft, so opening the file again mends nothing
		return false
	}
	selection := self.selection
	selection.DraftId = current.DraftId
	answer, err = self.call(ctx, "files.open", &sidecar.FileEditorCall{FileOpenArgs: selection})
	if err != nil || answer == nil || answer.Editor == nil || answer.Editor.SessionId == "" {
		return false
	}
	next := answer.Editor
	others := next.DraftId != "" && next.Text != current.Text && !self.given.holds(next.Text)
	if next.Path != current.Path || next.Version != current.Version || next.ReadOnly != current.ReadOnly || others {
		self.apart = true
		self.call(ctx, "files.leave", &sidecar.FileEditorCall{SessionId: next.SessionId})
		return false
	}
	reopened := *current
	reopened.SessionId, reopened.DraftId = next.SessionId, next.DraftId
	self.opened = &reopened
	// a daemon that could not read the file for a moment still has the earlier editor, which would hold agents off it
	self.call(context.WithoutCancel(ctx), "files.leave", &sidecar.FileEditorCall{SessionId: current.SessionId})
	return true
}

// Seals the person's text as their draft, in a new editor where the daemon lost the one it had.
func (self *urFileEditor) keep(ctx context.Context, text string) error {
	err := self.draft(ctx, self.opened.SessionId, text)
	if err != nil && self.reattach(ctx) {
		err = self.draft(ctx, self.opened.SessionId, text)
	}
	return err
}

// The last place for text the daemon did not take, as ur's own editor closes. Nothing else holds it, so it goes to a
// private file, and the error says where that is.
func (self *urFileEditor) rescue(ctx context.Context, text string, cause error) error {
	if self.keep(context.WithoutCancel(ctx), text) == nil {
		return nil
	}
	dir, err := makeUrHarnessInstructionsEditDirectory()
	if err != nil {
		return errors.Join(cause, err)
	}
	name, ok := urFileCopyName(self.opened.Path)
	if !ok {
		name = "draft.txt"
	}
	file := filepath.Join(dir, name)
	release, err := prepareUrHarnessInstructionsEditFile(file, text)
	if release != nil {
		release()
	}
	if err != nil {
		return errors.Join(cause, err)
	}
	return fmt.Errorf("could not keep the draft. Recover it from %s: %w", urSearchSafe(file), cause)
}

// Give the terminal to a waiting editor, using a copy for EVS, an
// attached host or a draft that must never overwrite the base on open.
func (self *urFileEditor) external(ctx context.Context, command string) error {
	id := self.opened.SessionId
	if self.inPlace("") {
		answer, err := self.call(ctx, "files.external", &sidecar.FileEditorCall{SessionId: id, OpenIn: urFileCommandName(command)})
		if err != nil {
			return err
		}
		if answer.Editor == nil || answer.Editor.State != "external" || answer.Editor.SessionId != id || answer.Editor.Version != self.opened.Version || answer.Editor.Path == "" || !self.inPlace(answer.Editor.Path) {
			return sidecar.ErrFileVersionChanged
		}
		started := time.Now()
		editErr := editUrHarnessInstructionsOnTty(ctx, command, filepath.FromSlash(answer.Editor.Path))
		elapsed := time.Since(started)
		finished, err := self.call(context.WithoutCancel(ctx), "files.written", &sidecar.FileEditorCall{SessionId: id})
		if err != nil {
			return err
		}
		if finished.Editor == nil || finished.Editor.SessionId != id || finished.Editor.Path != answer.Editor.Path {
			return sidecar.ErrFileVersionChanged
		}
		if finished.Editor.State == "external_conflict" {
			return errors.Join(editErr, self.displaced(ctx, finished.Editor))
		}
		self.report(finished.Editor, elapsed)
		return editErr
	}
	name, ok := urFileCopyName(self.opened.Path)
	if !ok {
		return sidecar.ErrFileEditorReadOnly
	}
	var file, dir string
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		answer, err := self.call(ctx, "files.copy", &sidecar.FileEditorCall{SessionId: id, OpenIn: urFileCommandName(command)})
		if err != nil {
			return err
		}
		if answer.Editor == nil || answer.Editor.SessionId != id || answer.Editor.State != "copy" {
			return sidecar.ErrFileVersionChanged
		}
		file = answer.Editor.Path
		dir = filepath.Dir(file)
		if !filepath.IsAbs(file) || filepath.Base(file) != name || !strings.HasPrefix(filepath.Base(dir), "ur-open-") {
			return sidecar.ErrFileVersionChanged
		}
	} else {
		var err error
		dir, err = makeUrHarnessInstructionsEditDirectory()
		if err != nil {
			return err
		}
		file = filepath.Join(dir, name)
		release, err := prepareUrHarnessInstructionsEditFile(file, self.opened.Text)
		if err != nil {
			_ = os.RemoveAll(dir)
			return err
		}
		if release != nil {
			defer release()
		}
	}
	if urVerifyEditorCopy != nil {
		if err := urVerifyEditorCopy(file); err != nil {
			return err
		}
	}
	clean := true
	defer func() {
		if clean {
			_ = os.Remove(file)
			_ = os.Remove(dir)
		}
	}()
	started := time.Now()
	editErr := editUrHarnessInstructionsOnTty(ctx, command, file)
	elapsed := time.Since(started)
	text, err := urReadEditorCopy(dir, name, self.opened.EditByteCount)
	if err != nil {
		clean = false
		return fmt.Errorf("could not read the edit. Recover it from %s: %w", urSearchSafe(file), err)
	}
	if text == self.opened.Text {
		unchanged := *self.opened
		unchanged.State = "unchanged"
		self.report(&unchanged, elapsed)
		return editErr
	}
	if err := self.keep(context.WithoutCancel(ctx), text); err != nil {
		clean = false
		return fmt.Errorf("could not keep the draft. Recover it from %s: %w", urSearchSafe(file), err)
	}
	if editErr != nil {
		return editErr
	}
	return self.save(ctx, text, "")
}

// Warn when an editor probably returned before its window closed.
func (self *urFileEditor) report(result *sidecar.FileEditorResult, elapsed time.Duration) {
	if result.State == "unchanged" && elapsed < time.Second {
		self.say("Your editor returned at once: a graphical one needs to wait, as `code --wait` does")
		return
	}
	self.say(result.File().Line())
}

// A conflict is a human decision. Showing the diff never authorizes a
// second merge, an overwrite or removal of the person's draft.
func (self *urFileEditor) save(ctx context.Context, text, choice string) error {
	send := func() (*sidecar.FileEditorAnswer, error) {
		return self.call(ctx, "files.save", &sidecar.FileEditorCall{SessionId: self.opened.SessionId, Text: text, Choice: choice})
	}
	if choice == "" {
		self.given.add(text)
	}
	answer, err := send()
	if err != nil && choice == "" && self.reattach(ctx) {
		// The daemon restarted since the last draft. A choice is for a conflict it told of, which went with it, so one of
		// those is not sent again, and the draft it chose for stays.
		answer, err = send()
	}
	if err != nil {
		return err
	}
	if answer.Editor == nil {
		return sidecar.ErrFileVersionChanged
	}
	if answer.Editor.State != "conflict" {
		self.say(answer.Editor.File().Line())
		return nil
	}
	if self.console {
		decision, err := self.consoleConflict(ctx, answer.Editor)
		if err != nil || decision == "" {
			return err
		}
		if decision == "resolve" {
			return self.builtin(ctx, answer.Editor.Text, decision)
		}
		return self.save(ctx, "", decision)
	}
	fmt.Fprintln(self.tty, urSearchSafe(urFileConflicted(answer.Editor)))
	for _, row := range strings.Split(answer.Editor.Text, "\n") {
		fmt.Fprintln(self.tty, urSearchSafe(row))
	}
	fmt.Fprint(self.tty, "Keep mine (m), take theirs (t), save mine as a copy (c), resolve (r), leave draft (Enter) ")
	line, err := self.tty.readLine()
	if err != nil {
		return err
	}
	if line == "r" {
		return self.builtin(ctx, answer.Editor.Text, "resolve")
	}
	if decision := map[string]string{"m": "mine", "t": "theirs", "c": "copy"}[line]; decision != "" {
		return self.save(ctx, "", decision)
	}
	return nil
}
