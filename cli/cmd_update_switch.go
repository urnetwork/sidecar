// Updating a script install (DESIGN-COMPUTE §45.6, §45.8, §45.12; D-UPD-6, D-UPD-8, D-UPD-13): the new release beside
// the old, and one rename.
//
//	fetch     as the person: ur-<version>-linux-<arch>.tar.gz from the GitHub release into the person's cache,
//	          stopped past its listed size, then its SHA-256 against the signed sums
//	preview   the version from and to, how this ur came, "signed by both release keys", what changes, each sudo
//	          step as it will run, the daemons, the release notes' link; then one question on /dev/tty, No by default
//	cut off   what an update cut off before left, .incoming's files, a release folder above the one in use and the
//	          link's temporary twin, removed first, each named
//	copy      sudo: the archive into <lib>/.incoming/, a link put in its place as a link, never what it names
//	          (urUpdateCopySteps); ur reads that copy, which only root can change, and checks its SHA-256, its size and
//	          its entries again, so nothing of the person's can swap it after the first check
//	unpack    sudo: into a new folder, <lib>/<version>/
//	switch    sudo: a new link beside the old, <bin>/.ur.new, then one rename over <bin>/ur, so every program that
//	          starts ur gets the old release or the new, never neither
//	test      the new ur's self-test through the link: `ur --version` names the statement's version, and
//	          `ur update --self-test` passes; on a failure the link is renamed back at once, and the new folder goes
//	clean     sudo: every release folder but the new and the one before it, and .incoming's archive
//	back      `ur update --rollback`: the link renamed back to the kept release before the one in use, after one
//	          question; the floor stays, so the next ur update offers the newer release again
//
// A step that fails before the switch changes nothing in use, and its folder and copy are removed. Every root step is
// a plain system command, install, cp, chmod, tar, ln, mv or rm, shown in the preview as it will run; ur itself never
// runs as root. Without a terminal, --yes goes on only where `sudo -n true` passes, and each step then runs as `sudo -n`.
// The steps stand on the release in use when ur looked: where another update or a rollback ended while the person was
// asked, nothing is done (stillInstalled). A Ctrl-C stops the steps before the switch and the self-test, never what puts
// things back.

package cli

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// One step of an update: a root step run through sudo, or one of ur's own, run as the person.
type urUpdateStep struct {
	// The command after sudo, as it runs: fullPaths gives it its full path before it is shown.
	argv []string
	// ur's own step: its line in the preview, and what it does.
	own   string
	check func() error
}

// A root step: argv, run after sudo.
func urUpdateSudoStep(argv ...string) *urUpdateStep {
	return &urUpdateStep{argv: argv}
}

// One of ur's own steps, run as the person between the root steps: line names it in the preview.
func urUpdateOwnStep(line string, check func() error) *urUpdateStep {
	return &urUpdateStep{own: line, check: check}
}

// The steps that copy from, the person's own download of name, to to in a folder root owns. A process of the person's
// can put a link there after the first check, and root would copy whatever the link names, for everyone to read:
// `cp -P` copies such a link as a link, and the copy is opened to readers once ur has seen that it is a plain file.
func urUpdateCopySteps(from string, to string, name string) []*urUpdateStep {
	return []*urUpdateStep{
		urUpdateSudoStep("cp", "-P", from, to),
		urUpdateOwnStep(fmt.Sprintf("checks that %s is a plain file, not a link", to), func() error {
			info, err := os.Lstat(to)
			if err != nil {
				return fmt.Errorf("refused: the copy of %s in root's folder: %w", name, err)
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("refused: the copy of %s in root's folder is not a plain file, so something changed it after the first check", name)
			}
			return nil
		}),
		urUpdateSudoStep("chmod", "0644", to),
	}
}

// Of steps that each remove their last word, those whose file or folder is there, and none where no step of this run's
// ended: a Ctrl-C at sudo's first question for a password has made nothing, whatever an update cut off before it left
// there, and sudo is not run to remove nothing, which would ask for the password again. What was left goes first in the
// next ur update.
func urUpdateRemovals(endedCount int, steps ...*urUpdateStep) []*urUpdateStep {
	if endedCount == 0 {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(steps), func(step *urUpdateStep) bool {
		_, err := os.Lstat(step.argv[len(step.argv)-1])
		return errors.Is(err, os.ErrNotExist)
	})
}

// argv as a person would type it, each word quoted where the shell would need it.
func urUpdateQuote(argv []string) string {
	words := []string{}
	for _, word := range argv {
		if word != "" && strings.Trim(word, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./=:+,@") == "" {
			words = append(words, word)
			continue
		}
		words = append(words, "'"+strings.ReplaceAll(word, "'", `'\''`)+"'")
	}
	return strings.Join(words, " ")
}

// Gives the root steps of each group their programs' full paths, and answers sudo's, for the preview and the run alike.
func (self *urUpdater) fullPaths(groups ...[]*urUpdateStep) ([]string, error) {
	sudo, err := self.host.tool("sudo")
	if err != nil {
		return nil, err
	}
	for _, step := range slices.Concat(groups...) {
		// a step that two groups share has its path already
		if step.check != nil || filepath.IsAbs(step.argv[0]) {
			continue
		}
		if step.argv[0], err = self.host.tool(step.argv[0]); err != nil {
			return nil, err
		}
	}
	return []string{sudo}, nil
}

// The preview's line for step, with the sudo words it runs under.
func urUpdateStepLine(sudo []string, step *urUpdateStep) string {
	if step.check != nil {
		return "ur: " + step.own
	}
	return urUpdateQuote(append(slices.Clone(sudo), step.argv...))
}

// Runs steps in order under sudo, stopping at the first that fails.
func (self *urUpdater) runSteps(ctx context.Context, sudo []string, steps []*urUpdateStep) error {
	_, err := self.runCountedSteps(ctx, sudo, steps)
	return err
}

// runSteps, with how many of the steps ended well.
func (self *urUpdater) runCountedSteps(ctx context.Context, sudo []string, steps []*urUpdateStep) (int, error) {
	for i, step := range steps {
		if step.check != nil {
			if err := step.check(); err != nil {
				return i, err
			}
			continue
		}
		argv := append(slices.Clone(sudo), step.argv...)
		if output, err := self.host.run(ctx, argv); err != nil {
			detail := strings.TrimSpace(string(output))
			if detail != "" {
				detail = ": " + detail
			}
			return i, fmt.Errorf("%s failed: %w%s", urUpdateQuote(argv), err, detail)
		}
	}
	return len(steps), nil
}

// Asks the person, after the preview: with a terminal, question on it, No by default; with --yes, yes, and with no
// terminal only where sudo -n needs no password. Answers whether to go on and the sudo words the steps run under, sudo's
// own or those with -n. With neither a terminal nor --yes, nothing changes, and ur says so.
func (self *urUpdater) approve(ctx context.Context, sudo []string, question string, yes bool) (bool, []string, error) {
	terminal := false
	if tty, err := self.cli.openTty(); err == nil {
		terminal = true
		tty.Close()
	}
	if !terminal && !yes {
		self.cli.printf("No terminal to ask on, so nothing changed: run ur update at a terminal, or ur update --yes where sudo -n needs no password.\n")
		return false, nil, nil
	}
	if !terminal {
		nothing, err := self.host.tool("true")
		if err != nil {
			return false, nil, err
		}
		silent := append(slices.Clone(sudo), "-n")
		if _, err := self.host.run(ctx, append(slices.Clone(silent), nothing)); err != nil {
			return false, nil, errors.New("refused: with no terminal, ur update --yes goes on only where sudo -n needs no password, and here sudo asks for one")
		}
		return true, silent, nil
	}
	if yes {
		return true, sudo, nil
	}
	approved, err := confirmOnTty(self.cli, question)
	if err != nil {
		return false, nil, err
	}
	if !approved {
		self.cli.printf("Nothing changed.\n")
	}
	return approved, sudo, nil
}

// Prints the preview (DESIGN-UI.md CN21, in §45.8's words until its mock lands): what changes, every step sudo runs,
// the self-test, and the steps sudo runs instead when a step or the self-test fails, so nothing runs as root that the
// preview did not name. sudo is a terminal's, before the answer is known.
func (self *urUpdater) printPreview(install *urUpdateInstall, result *urUpdateCheckResult, changes []string, sudo []string, steps []*urUpdateStep, selfTest string, failSteps []*urUpdateStep) {
	self.cli.printf("Update ur %s to %s\n", result.running.text, result.version.text)
	self.cli.printf("  how it came    %s\n", install.who)
	self.cli.printf("  signed         signed by both release keys, %s\n", result.statement.Signed.UTC().Format(time.DateOnly))
	for i, change := range changes {
		label := ""
		if i == 0 {
			label = "what changes"
		}
		self.cli.printf("  %-14s %s\n", label, change)
	}
	self.cli.printf("  sudo runs, each as it will run:\n")
	for _, step := range steps {
		self.cli.printf("    %s\n", urUpdateStepLine(sudo, step))
	}
	if selfTest != "" {
		self.cli.printf("  then           %s\n", selfTest)
	}
	if 0 < len(failSteps) {
		self.cli.printf("  if a step or the self-test fails, sudo runs instead:\n")
		for _, step := range failSteps {
			self.cli.printf("    %s\n", urUpdateStepLine(sudo, step))
		}
	}
	self.cli.printf("  daemons        %s\n", self.host.daemonsLine(result.running.text, result.version.text))
	self.cli.printf("  release notes  %s\n", self.settings.releaseNotesUrl(result.version))
	for _, note := range result.notes() {
		self.cli.printf("  %s\n", note)
	}
}

// A script install's release folders under lib, by version, newest first: names that parse as versions alone.
func urUpdateReleaseFolders(lib string) ([]urUpdateVersion, error) {
	entries, err := os.ReadDir(lib)
	if err != nil {
		return nil, err
	}
	versions := []urUpdateVersion{}
	for _, entry := range entries {
		version, err := parseUrUpdateVersion(entry.Name())
		if err != nil || !entry.IsDir() {
			continue
		}
		versions = append(versions, version)
	}
	slices.SortFunc(versions, func(a urUpdateVersion, b urUpdateVersion) int { return b.compare(a) })
	return versions, nil
}

// The steps that clean what a cut-off update left, each with the line the preview names it by: .incoming's files, a
// release folder above the one in use, and the link's temporary twin.
func (self *urUpdater) scriptLeftovers(install *urUpdateInstall) ([]*urUpdateStep, []string, error) {
	lib := self.settings.ScriptLibDirectory
	current, err := parseUrUpdateVersion(install.current)
	if err != nil {
		return nil, nil, err
	}
	steps := []*urUpdateStep{}
	named := []string{}
	incoming := filepath.Join(lib, ".incoming")
	if entries, err := os.ReadDir(incoming); err == nil {
		for _, entry := range entries {
			path := filepath.Join(incoming, entry.Name())
			steps = append(steps, urUpdateSudoStep("rm", "-rf", path))
			named = append(named, path)
		}
	}
	versions, err := urUpdateReleaseFolders(lib)
	if err != nil {
		return nil, nil, err
	}
	for _, version := range versions {
		if 0 < version.compare(current) {
			path := filepath.Join(lib, version.text)
			steps = append(steps, urUpdateSudoStep("rm", "-rf", path))
			named = append(named, path)
		}
	}
	twin := filepath.Join(self.settings.ScriptBinDirectory, ".ur.new")
	if _, err := os.Lstat(twin); err == nil {
		steps = append(steps, urUpdateSudoStep("rm", "-f", twin))
		named = append(named, twin)
	}
	return steps, named, nil
}

// The second check of the archive in root's folder: its SHA-256 and size, then each entry a plain path inside the
// folder, a file, a folder or a link that stays inside it, with ur a file at its top.
func urUpdateCheckArchive(path string, name string, sum string, size int64, entryCount int) error {
	actual, err := urReleaseFileSum(path)
	if err != nil {
		return fmt.Errorf("refused: the copy of %s in root's folder: %w", name, err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("refused: the copy of %s in root's folder: %w", name, err)
	}
	if actual != sum || info.Size() != size {
		return fmt.Errorf("refused: the copy of %s in root's folder does not match its signed sum, so something changed it after the first check", name)
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	unzipped, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("refused: %s is not a gzip archive", name)
	}
	reader := tar.NewReader(unzipped)
	found := false
	for count := 0; ; count += 1 {
		if entryCount <= count {
			return fmt.Errorf("refused: %s holds more than %d entries", name, entryCount)
		}
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("refused: %s does not read as a tar archive: %w", name, err)
		}
		entry := filepath.Clean(header.Name)
		if !filepath.IsLocal(entry) {
			return fmt.Errorf("refused: %s holds %q, outside its folder", name, header.Name)
		}
		switch header.Typeflag {
		case tar.TypeReg, tar.TypeDir:
		case tar.TypeSymlink:
			if filepath.IsAbs(header.Linkname) || !filepath.IsLocal(filepath.Join(filepath.Dir(entry), header.Linkname)) {
				return fmt.Errorf("refused: %s holds a link %q leading outside its folder", name, header.Name)
			}
		default:
			return fmt.Errorf("refused: %s holds %q, neither a file, a folder nor a link", name, header.Name)
		}
		if entry == "ur" && header.Typeflag == tar.TypeReg {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("refused: %s holds no ur", name)
	}
	return nil
}

// Updates a script install to result's verified release (§45.8), or, with dryRun, prints what it would do.
func (self *urUpdater) updateScript(ctx context.Context, install *urUpdateInstall, result *urUpdateCheckResult, dryRun bool, yes bool) error {
	version := result.version.text
	archive := fmt.Sprintf("ur-%s-linux-%s.tar.gz", version, self.host.goarch)
	size, sized := result.statement.Sizes[archive]
	sum, listed := result.sums[archive]
	if !listed {
		return fmt.Errorf("refused: ur %s's signed SHA256SUMS lists no %s", version, archive)
	}
	if !sized {
		return fmt.Errorf("refused: ur %s's ur-release.json lists no size for %s", version, archive)
	}
	lib := self.settings.ScriptLibDirectory
	bin := self.settings.ScriptBinDirectory
	cacheDirectory, err := self.host.cacheDirectory(self.cli)
	if err != nil {
		return err
	}
	cached := filepath.Join(cacheDirectory, archive)
	incoming := filepath.Join(lib, ".incoming", archive)
	folder := filepath.Join(lib, version)
	twin := filepath.Join(bin, ".ur.new")
	link := install.link

	leftovers, leftoverNames, err := self.scriptLeftovers(install)
	if err != nil {
		return err
	}
	// a check of the copy root owns; the second for the archive (§45.8's copy)
	second := urUpdateOwnStep(fmt.Sprintf("checks %s again: its SHA-256, its size and its entries", incoming), func() error {
		return urUpdateCheckArchive(incoming, archive, sum, size, self.settings.ArchiveEntryCount)
	})
	before := slices.Concat(leftovers,
		[]*urUpdateStep{urUpdateSudoStep("install", "-d", "-m", "0755", filepath.Join(lib, ".incoming"))},
		urUpdateCopySteps(cached, incoming, archive),
		[]*urUpdateStep{
			second,
			urUpdateSudoStep("install", "-d", "-m", "0755", folder),
			urUpdateSudoStep("tar", "-xzf", incoming, "-C", folder, "--no-same-owner"),
		},
	)
	switchSteps := []*urUpdateStep{
		urUpdateSudoStep("ln", "-sfn", filepath.Join(folder, "ur"), twin),
		urUpdateSudoStep("mv", "-f", twin, link),
	}
	back := []*urUpdateStep{
		urUpdateSudoStep("ln", "-sfn", filepath.Join(lib, install.current, "ur"), twin),
		urUpdateSudoStep("mv", "-f", twin, link),
	}
	undo := []*urUpdateStep{
		urUpdateSudoStep("rm", "-rf", folder),
		urUpdateSudoStep("rm", "-f", incoming),
	}
	clean := []*urUpdateStep{}
	versions, err := urUpdateReleaseFolders(lib)
	if err != nil {
		return err
	}
	// the new release and the one in use stay, with ScriptKeptReleaseCount's older ones past those two; every other
	// folder goes, the ones above the one in use among the leftovers already
	current, err := parseUrUpdateVersion(install.current)
	if err != nil {
		return err
	}
	olderKeptCount := self.settings.ScriptKeptReleaseCount - 2
	for _, folderVersion := range versions {
		if folderVersion.text == version || 0 <= folderVersion.compare(current) {
			continue
		}
		if 0 < olderKeptCount {
			olderKeptCount -= 1
			continue
		}
		clean = append(clean, urUpdateSudoStep("rm", "-rf", filepath.Join(lib, folderVersion.text)))
	}
	clean = append(clean, urUpdateSudoStep("rm", "-f", incoming))

	sudo, err := self.fullPaths(before, switchSteps, back, undo, clean)
	if err != nil {
		return err
	}
	changes := []string{
		fmt.Sprintf("a new release folder, %s, and the link %s moved to it in one rename", folder, link),
		fmt.Sprintf("%s's folder is kept, to go back to", install.current),
	}
	for _, name := range leftoverNames {
		changes = append(changes, fmt.Sprintf("first, %s, left by an update that did not finish or was rolled back, is removed", name))
	}
	steps := slices.Concat(before, switchSteps, clean)
	selfTest := fmt.Sprintf("the new ur's self-test, %s --version and %s update --self-test; if it fails, the link goes back to %s at once", link, link, install.current)
	failSteps := slices.Concat(back, undo)
	if dryRun {
		self.cli.printf("ur fetches %s from the release, stopped past its listed %s, and checks it against the signed sums, as you.\n", archive, urUpdateByteCount(size))
		self.printPreview(install, result, changes, sudo, steps, selfTest, failSteps)
		self.cli.printf("Nothing was done (--dry-run).\n")
		return nil
	}

	address := self.settings.releaseFileUrl(result.version, archive)
	if err := self.download(ctx, address, archive, cached, size); err != nil {
		return err
	}
	defer os.Remove(cached)
	if err := urUpdateCheckFile(cached, archive, sum, size); err != nil {
		os.Remove(cached)
		return err
	}
	self.printPreview(install, result, changes, sudo, steps, selfTest, failSteps)
	approved, sudo, err := self.approve(ctx, sudo, fmt.Sprintf("Update ur %s to %s?", install.current, version), yes)
	if err != nil || !approved {
		return err
	}

	if err := self.stillInstalled(install); err != nil {
		return err
	}
	if _, names, err := self.scriptLeftovers(install); err != nil || !slices.Equal(names, leftoverNames) {
		return fmt.Errorf("another update of ur began in %s while ur was asking, so nothing was done: run ur update again", lib)
	}

	// what puts things back runs to its end once the person has pressed Ctrl-C too, and so does the rename, which is
	// done or not by then
	standing := context.WithoutCancel(ctx)
	endedCount, err := self.runCountedSteps(ctx, sudo, before)
	if err != nil {
		// nothing in use changed: the new folder and the copy go
		if undoErr := self.runSteps(standing, sudo, urUpdateRemovals(endedCount, undo...)); undoErr != nil {
			return fmt.Errorf("%w; nothing in use changed, and cleaning up failed too, which the next ur update does first: %w", err, undoErr)
		}
		return fmt.Errorf("%w; nothing in use changed", err)
	}
	if err := self.runSteps(standing, sudo, switchSteps); err != nil {
		// a failed ln or mv leaves the old link in place; an mv that a signal ended may have moved it, and the folder it
		// names then stays until the link is back
		if self.stillInstalled(install) != nil {
			if backErr := self.runSteps(standing, sudo, back); backErr != nil {
				return fmt.Errorf("%w, and going back to %s failed too: %w", err, install.current, backErr)
			}
		}
		self.runSteps(standing, sudo, urUpdateRemovals(endedCount, undo...))
		return fmt.Errorf("%w; ur is still %s", err, install.current)
	}
	if err := self.selfTestThrough(ctx, link, version); err != nil {
		if backErr := self.runSteps(standing, sudo, back); backErr != nil {
			return fmt.Errorf("ur %s failed its self-test (%w), and going back to %s failed too: %w", version, err, install.current, backErr)
		}
		self.runSteps(standing, sudo, urUpdateRemovals(endedCount, undo...))
		return fmt.Errorf("ur %s failed its self-test (%w), so ur went back to %s at once", version, err, install.current)
	}
	if err := self.runSteps(standing, sudo, clean); err != nil {
		self.cli.printf("ur is %s now; cleaning the older releases failed, and the next ur update does it first: %s\n", version, err)
		return nil
	}
	self.cli.printf("ur is %s now. %s is kept: ur update --rollback goes back to it.\n", version, install.current)
	return nil
}

// The new release's self-test through link: `<link> --version` names version, and `<link> update --self-test` passes.
func (self *urUpdater) selfTestThrough(ctx context.Context, link string, version string) error {
	ctx, cancel := context.WithTimeout(ctx, self.settings.SelfTestTimeout)
	defer cancel()
	output, err := self.host.run(ctx, []string{link, "--version"})
	if err != nil {
		return fmt.Errorf("%s --version failed: %w", link, err)
	}
	if urReleaseName(strings.TrimSpace(string(output))) != urProgramName+" "+version {
		return fmt.Errorf("%s --version named %q, not ur %s", link, strings.TrimSpace(string(output)), version)
	}
	if output, err := self.host.run(ctx, []string{link, "update", "--self-test"}); err != nil {
		return fmt.Errorf("%s update --self-test failed: %w: %s", link, err, strings.TrimSpace(string(output)))
	}
	return nil
}

// `ur update --self-test`, run by the update on a new release through its link: the new ur starts, which it does only
// where its release keys parse, and the folder it runs from holds it as a plain file.
func (self *urUpdater) selfTest() error {
	executable, err := self.host.executable()
	if err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return err
	}
	info, err := os.Lstat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a plain file", resolved)
	}
	self.cli.printf("ur %s: self-test passed\n", self.host.version)
	return nil
}

// `ur update --rollback` (§45.8's back, §45.9's back).
func (self *urUpdater) rollback(ctx context.Context, install *urUpdateInstall, yes bool) error {
	switch install.kind {
	case urUpdateInstallPackage:
		self.cli.printf("ur update --rollback is for script installs. %s\n", self.packageWayBack(install.owner))
		return nil
	case urUpdateInstallScript:
	default:
		self.cli.printf("ur update --rollback is for script installs. %s\n", install.who)
		return nil
	}
	current, err := parseUrUpdateVersion(install.current)
	if err != nil {
		return err
	}
	versions, err := urUpdateReleaseFolders(self.settings.ScriptLibDirectory)
	if err != nil {
		return err
	}
	kept := func(version string) bool {
		info, err := os.Lstat(filepath.Join(self.settings.ScriptLibDirectory, version, "ur"))
		return err == nil && info.Mode().IsRegular()
	}
	previous := ""
	for _, version := range versions {
		if version.compare(current) < 0 && kept(version.text) {
			previous = version.text
			break
		}
	}
	if previous == "" {
		return fmt.Errorf("no release before %s is kept in %s to go back to", install.current, self.settings.ScriptLibDirectory)
	}
	twin := filepath.Join(self.settings.ScriptBinDirectory, ".ur.new")
	target := filepath.Join(self.settings.ScriptLibDirectory, previous, "ur")
	steps := []*urUpdateStep{
		urUpdateSudoStep("ln", "-sfn", target, twin),
		urUpdateSudoStep("mv", "-f", twin, install.link),
	}
	sudo, err := self.fullPaths(steps)
	if err != nil {
		return err
	}
	self.cli.printf("Roll ur %s back to %s\n", install.current, previous)
	self.cli.printf("  how it came    %s\n", install.who)
	self.cli.printf("  what changes   the link %s moved back to %s's folder in one rename; %s's folder stays\n", install.link, previous, install.current)
	self.cli.printf("  sudo runs, each as it will run:\n")
	for _, step := range steps {
		self.cli.printf("    %s\n", urUpdateStepLine(sudo, step))
	}
	self.cli.printf("  the floor stays, so the next ur update offers the newer release again\n")
	approved, sudo, err := self.approve(ctx, sudo, fmt.Sprintf("Roll ur %s back to %s?", install.current, previous), yes)
	if err != nil || !approved {
		return err
	}
	if err := self.stillInstalled(install); err != nil {
		return err
	}
	if !kept(previous) {
		return fmt.Errorf("ur %s is no longer kept in %s, so nothing was done", previous, self.settings.ScriptLibDirectory)
	}
	if err := self.runSteps(ctx, sudo, steps); err != nil {
		if named, linkErr := os.Readlink(install.link); linkErr == nil && named == target {
			// a Ctrl-C ended the rename's step once the rename was done
			return fmt.Errorf("%w; ur is %s all the same", err, previous)
		}
		return fmt.Errorf("%w; ur is still %s", err, install.current)
	}
	self.cli.printf("ur is %s again.\n", previous)
	return nil
}
