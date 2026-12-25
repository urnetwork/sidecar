//go:build !ios_extension && !sidecar_http

// What the run changed, for its delivery reviewer (§49.5): the diff and each changed file whole, read by the Harness
// from the files themselves and never from what the worker says it did.
//
//	local    the write and edit tools keep a file's content from before the run's first change to it, so a delivery
//	         has the content on both sides of the diff
//	enclave  a run changes its checkout through commands, which name no file, so the Harness pins the checkout's tree
//	         before the worker's first turn and compares the delivered tree with it, with the enclave's own git and
//	         the same gate, bounds and taint as every check (harness_environment.go)
//
// A changed file that is not text, and a diff over its bound, is named as left out, never shown in part.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// The enclave's git and base64 did not give a checkout's changes whole.
var errHarnessReviewCheckout = errors.New("the enclave checkout's changes could not be read")

// One file from before the run's first change to it.
type harnessReviewBefore struct {
	content []byte
	exists  bool
	// The content is over the bound, so there is no diff to show.
	skipped bool
}

// A local run's files from before it changed them, by workspace path. The tools add to it as they write, beside each
// other, each path's first change under that path's mutation lock.
type harnessReviewBase struct {
	limit int64

	stateLock sync.Mutex
	files     map[string]*harnessReviewBefore
}

// A base for one prompt, keeping files of at most limit bytes.
func newHarnessReviewBase(limit int64) *harnessReviewBase {
	return &harnessReviewBase{limit: limit, files: map[string]*harnessReviewBefore{}}
}

// Keeps held as it stands, where the run has not changed it before. The caller holds held's mutation lock.
func (self *harnessReviewBase) keep(workspace *harnessWorkspace, held string) {
	kept := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.files[held] != nil
	}()
	if kept {
		return
	}
	before := &harnessReviewBefore{exists: true}
	data, _, err := workspace.ReadFile(held, self.limit)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		before.exists = false
	case err != nil:
		before.skipped = true
	default:
		before.content = data
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.files[held] == nil {
		self.files[held] = before
	}
}

// The patch from the kept files to files, as git prints one, and the names of those it could not compare.
func (self *harnessReviewBase) diff(files []harnessReviewFile) (string, []string) {
	settings := DefaultGitSettings()
	const mode = 0o100644
	var pairs []*GitDiffFile
	var omitted []string
	for _, file := range files {
		held, err := harnessWorkspacePath(file.Name)
		if err != nil {
			omitted = append(omitted, file.Name)
			continue
		}
		before := func() *harnessReviewBefore {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.files[held]
		}()
		if before == nil || before.skipped {
			omitted = append(omitted, file.Name)
			continue
		}
		after := []byte(file.Content)
		if before.exists && bytes.Equal(before.content, after) {
			continue
		}
		pair := &GitDiffFile{Status: GitDiffModified, OldPath: held, NewPath: held, OldMode: mode, NewMode: mode,
			oldContent: before.content, newContent: after, context: settings.Diff.ContextLineCount}
		if !before.exists {
			pair.Status, pair.OldPath, pair.OldMode = GitDiffAdded, "", 0
		}
		pair.Hunks, pair.Binary = gitDiffFileHunks(pair, settings)
		pairs = append(pairs, pair)
	}
	if len(pairs) == 0 {
		return "", omitted
	}
	return strings.Join(GitDiffPatch(nil, pairs, settings), "\n") + "\n", omitted
}

// What the run's own tools changed, for the mentor that checks the work before delivery (§31.10). A change it cannot be
// shown whole is named.
func (self *harnessAgent) changesSection() string {
	guard, base := &self.amplifier, self.reviewBase.Load()
	names := slices.Sorted(maps.Keys(guard.files))
	diff, omitted := "", names
	if workspace := self.checkingWorkspace(); base != nil && workspace != nil {
		var files []harnessReviewFile
		omitted = nil
		for _, name := range names {
			data, _, err := workspace.ReadFile(name, base.limit)
			if err != nil || !utf8.Valid(data) {
				omitted = append(omitted, name)
				continue
			}
			files = append(files, harnessReviewFile{Name: name, Content: string(data)})
		}
		var unknown []string
		diff, unknown = base.diff(files)
		omitted = append(omitted, unknown...)
		if self.harness.settings.RubricEvidenceByteCount < len(diff) {
			diff, omitted = "", names
		}
	}
	section := ""
	if diff != "" {
		section += "\n" + HarnessUntrustedText("changes", diff)
	}
	if self.profile == HarnessProfileEnclave && len(guard.commands) != 0 {
		omitted = append(slices.Clone(omitted), "what the run's commands changed")
	}
	if len(omitted) != 0 {
		section += "\n" + HarnessUntrustedText("changes not shown", strings.Join(omitted, "\n"))
	}
	return section
}

// A tool about to change held in the run's workspace keeps the file for the run's delivery review, where it has one.
// The caller holds held's mutation lock.
func harnessKeepReviewBase(ctx context.Context, workspace *harnessWorkspace, held string) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call == nil || call.agent == nil {
		return
	}
	if base := call.agent.reviewBase.Load(); base != nil {
		base.keep(workspace, held)
	}
}

// The checkout an enclave run was given, as it stood before the worker's first turn.
type harnessReviewCheckout struct {
	directory string
	tree      string
}

// What changed in a checkout between two trees.
type harnessReviewChanges struct {
	tree  string
	diff  string
	files []harnessReviewFile
	// Changed files with no text to show, and a diff over the bound.
	omitted []string
}

// One changed path of git's raw diff, its new side.
type harnessReviewBlob struct {
	name string
	oid  string
}

// The working tree as a tree object, tracked and new files alike, through an index of its own, so the run's index,
// branch and files stay as they are. A repository with no commit yet starts from an empty tree.
const harnessReviewSnapshot = `tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export GIT_INDEX_FILE="$tmp/index"
if g rev-parse -q --verify 'HEAD^{commit}' >/dev/null; then g read-tree HEAD; else g read-tree --empty; fi
g add --all -- .
tree=$(g write-tree)
`

// Runs a fixed git command in the agent's current checkout, whole or not at all.
func (self *harnessAgent) reviewGit(ctx context.Context, command string) (string, error) {
	out, err := self.enclaveCheck(ctx, harnessCheckoutStart+command, false)
	if err != nil {
		return "", err
	}
	if out.TimedOut || out.StdoutTruncated || out.ExitCode == nil || *out.ExitCode != 0 {
		return "", errHarnessReviewCheckout
	}
	return out.Stdout, nil
}

// A run that has read something private runs no further command of the Harness's own in an enclave that reaches out
// (harness_tool_bash.go): the person approves a crossing for the agent's own call alone (§7.8). So its checkout can't be
// read for it either. The evidence then says the changes are not shown.
func (self *harnessAgent) commandsOver(ctx context.Context) bool {
	marks, err := self.run.Marks()
	if err != nil {
		return true
	}
	if marks&HarnessMarkPrivate == 0 {
		return false
	}
	role := self.run.crossingRole()
	if role == nil {
		return true
	}
	view, err := role.crossingView(ctx)
	return err != nil || !view.valid() || view.reaches()
}

// Whether the run read something private and never used the container: it changed no file there, and no command may say so.
func (self *harnessAgent) checkoutUntouched(ctx context.Context) bool {
	return !slices.Contains(self.run.TaintReasons(), harnessContainerTaint) && self.commandsOver(ctx)
}

// What a git command prints, whole or not at all, up to limit bytes. A command's own output is bounded and is text
// (harness_tool_bash.go), so it comes in base64 pieces that each fit one.
func (self *harnessAgent) reviewStream(ctx context.Context, command string, limit int64) ([]byte, error) {
	piece := int(self.harness.settings.BashStreamByteCount / 2)
	if piece <= 0 {
		return nil, errHarnessReviewCheckout
	}
	var stream []byte
	for index := 0; ; index++ {
		raw, err := self.reviewGit(ctx, `tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
`+command+` > "$tmp/out"
dd if="$tmp/out" bs=`+strconv.Itoa(piece)+` skip=`+strconv.Itoa(index)+` count=1 status=none | base64 | tr -d '\n'`)
		if err != nil {
			return nil, err
		}
		data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
		if err != nil || piece < len(data) || limit < int64(len(stream)+len(data)) {
			return nil, errHarnessReviewCheckout
		}
		stream = append(stream, data...)
		if len(data) < piece {
			return stream, nil
		}
	}
}

// The directory the agent's commands run in now.
func (self *harnessAgent) reviewDirectory() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.enclaveDir
}

// Pins the checkout before the worker's first turn. A container with no repository has no diff, and a run whose
// grant holds no commands changes no checkout. A later item starts in its own copy, which closes before the prompt
// ends, so its reviewer keeps the pin and the request of the reviewer before it for the turns after that. Where none came
// before it, as when the person turned the review on since, the tree that the first pass's gate pinned stands in.
func (self *harnessAgent) pinReviewCheckout(ctx context.Context, before *harnessDeliveryReviewer) {
	reviewer := self.reviewer
	if reviewer == nil || self.template != nil {
		// a template's runner has both trees whole
		return
	}
	if self.delivery.laterActive != 0 {
		// the prompt's delivery is behind it, so the item is reviewed as it is kept (reviewLater)
		reviewer.judged, reviewer.request = true, self.delivery.asked
		if before != nil {
			reviewer.checkout = before.checkout
			reviewer.earlierChecks, reviewer.earlierCost = before.spent()
		}
		if checkout := self.delivery.checkout; checkout != nil && reviewer.checkout == nil {
			reviewer.checkout = &harnessReviewCheckout{directory: harnessAttemptSource, tree: checkout.original}
		}
		return
	}
	if self.profile != HarnessProfileEnclave || !harnessHoldsRepository(self.harness.container) {
		return
	}
	raw, err := self.reviewGit(context.WithValue(ctx, harnessOpeningKey{}, true), harnessReviewSnapshot+`printf '%s\n' "$tree"`)
	if err != nil {
		return
	}
	if tree, err := harnessCheckoutOid(raw); err == nil {
		reviewer.checkout = &harnessReviewCheckout{directory: self.reviewDirectory(), tree: tree}
	}
}

// Starts the turns of a wake, a queued follow-up or the end check, which go on with a run that answered before. They end
// in a delivery of their own, which shows only what they wrote. Where the run has a first pass, an item that lands in them
// changes that one, so it is reviewed on its own, against what the person asked: the turns' own answer is to what started
// them. It comes before the turns' first message, which starts their own list of files.
func (self *harnessAgent) followDelivery() {
	if self.template != nil {
		return
	}
	d := &self.delivery
	if d.checkpoint == "" {
		if d.earlier == nil {
			d.earlier = map[string]bool{}
		}
		maps.Copy(d.earlier, self.amplifier.files)
	}
	if reviewer := self.reviewer; reviewer != nil {
		reviewer.judged, reviewer.follows, reviewer.request = false, d.checkpoint != "", d.asked
	}
}

// Takes in what starts a prompt: a new request stands alone, a follow-up queued while the run worked adds to it, and a
// wake asks for nothing. The words of a wake stand where the run has none of a person's or a program's.
func (self *harnessAgent) noteAsked(text string, followUp bool) {
	d := &self.delivery
	if followUp && d.asked != "" {
		d.asked += "\n\n" + text
	} else if d.asked == "" {
		d.asked = text
	}
}

// Back from a later item's copy to the prompt's own files, where the work to check is the delivery again: the person's
// request, and the outputs that the run's own folder holds. What an item wrote and the run didn't take over is only in
// the copy that closed and on the item's branch.
func (self *harnessAgent) leaveLaterReview() {
	if reviewer := self.reviewer; reviewer != nil && reviewer.request != "" {
		reviewer.task.Task.Request, reviewer.request = reviewer.request, ""
	}
	self.amplifier.files = map[string]bool{}
	for name := range self.delivery.outputs {
		self.amplifier.files[name] = true
	}
}

// The tree the current delivery is compared with: the one pinned, or in a later pass's own clone (§35.7) the commit
// that clone was opened at, since the clone holds no other of its parent's objects.
func (self *harnessDeliveryReviewer) baseTree() string {
	if self.checkout == nil {
		return ""
	}
	if self.agent.reviewDirectory() == self.checkout.directory {
		return self.checkout.tree
	}
	if later := self.agent.delivery.checkout; later != nil && later.directory == self.agent.reviewDirectory() {
		return later.parent
	}
	return ""
}

// Whether the checkout still holds the reviewed tree. An empty tree is a run with no checkout to compare.
func (self *harnessAgent) holdsReviewTree(ctx context.Context, tree string) bool {
	if tree == "" {
		return true
	}
	raw, err := self.reviewGit(ctx, harnessReviewSnapshot+`printf '%s\n' "$tree"`)
	if err != nil {
		return false
	}
	current, err := harnessCheckoutOid(raw)
	return err == nil && current == tree
}

// What the run changed in its checkout, or nil where it has none.
func (self *harnessDeliveryReviewer) checkoutChanges(ctx context.Context) (*harnessReviewChanges, error) {
	if self.checkout == nil || self.agent.commandsOver(ctx) {
		return nil, nil
	}
	base := self.baseTree()
	if base == "" {
		return nil, errHarnessReviewCheckout
	}
	agent := self.agent
	raw, err := agent.reviewGit(ctx, harnessReviewSnapshot+`printf '%s\n' "$tree"
g diff --raw -z --no-abbrev --no-renames --no-ext-diff `+base+` "$tree" -- | base64 | tr -d '\n'`)
	if err != nil {
		return nil, err
	}
	line, listing, _ := strings.Cut(raw, "\n")
	changes := &harnessReviewChanges{}
	if changes.tree, err = harnessCheckoutOid(line); err != nil {
		return nil, err
	}
	names, err := base64.StdEncoding.DecodeString(strings.TrimSpace(listing))
	if err != nil {
		return nil, errHarnessReviewCheckout
	}
	blobs, err := harnessReviewBlobs(string(names))
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return changes, nil
	}
	// the diff is evidence the reviewer can do without, and the changed files are not (harnessReviewInput.request)
	settings := agent.harness.settings.DeliveryReview
	diff, err := agent.reviewStream(ctx, "g diff --no-ext-diff --no-textconv --no-renames "+base+" "+changes.tree+" --", settings.ReviewFileByteCount)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		changes.omitted = append(changes.omitted, "the diff")
	}
	changes.diff = strings.ToValidUTF8(string(diff), "\uFFFD")
	room := settings.ReviewFileByteCount
	for group := range slices.Chunk(blobs, max(1, settings.ReviewReadFileCount)) {
		contents, err := agent.reviewBlobs(ctx, group, room)
		if err != nil {
			return nil, err
		}
		for i, content := range contents {
			room -= int64(len(content))
			if !utf8.Valid(content) || bytes.IndexByte(content, 0) >= 0 {
				changes.omitted = append(changes.omitted, fmt.Sprintf("%s, a binary file of %d bytes", group[i].name, len(content)))
				continue
			}
			changes.files = append(changes.files, harnessReviewFile{Name: group[i].name, Content: string(content)})
		}
	}
	return changes, nil
}

// The new side of each path in a raw diff's NUL-separated listing. A deleted file and a submodule have no file of
// their own to show, and the diff names both.
func harnessReviewBlobs(listing string) ([]harnessReviewBlob, error) {
	parts := strings.Split(strings.TrimSuffix(listing, "\x00"), "\x00")
	if listing == "" {
		return nil, nil
	}
	if len(parts)%2 != 0 {
		return nil, errHarnessReviewCheckout
	}
	var blobs []harnessReviewBlob
	for i := 0; i < len(parts); i += 2 {
		fields := strings.Fields(strings.TrimPrefix(parts[i], ":"))
		if len(fields) != 5 || parts[i+1] == "" || !strings.HasPrefix(parts[i], ":") {
			return nil, errHarnessReviewCheckout
		}
		if fields[4] == "D" || fields[1] == "160000" {
			continue
		}
		oid, err := harnessCheckoutOid(fields[3])
		if err != nil {
			return nil, err
		}
		blobs = append(blobs, harnessReviewBlob{name: strings.ToValidUTF8(parts[i+1], "\uFFFD"), oid: oid})
	}
	return blobs, nil
}

// Each blob's content, in order, over as many reads as they need, at most limit bytes of them.
func (self *harnessAgent) reviewBlobs(ctx context.Context, blobs []harnessReviewBlob, limit int64) ([][]byte, error) {
	oids := make([]string, 0, len(blobs))
	for _, blob := range blobs {
		oids = append(oids, blob.oid)
	}
	// each blob comes under a line naming it and its size, so the limit leaves room for those
	stream, err := self.reviewStream(ctx, `printf '%s\n' `+strings.Join(oids, " ")+` | g cat-file --batch`, limit+int64(len(blobs)*128))
	if err != nil {
		return nil, err
	}
	contents := make([][]byte, 0, len(blobs))
	for _, blob := range blobs {
		header, rest, found := bytes.Cut(stream, []byte("\n"))
		size, err := strconv.Atoi(strings.TrimPrefix(string(header), blob.oid+" blob "))
		if !found || err != nil || size < 0 || len(rest) < size+1 || rest[size] != '\n' {
			return nil, errHarnessReviewCheckout
		}
		contents = append(contents, rest[:size:size])
		stream = rest[size+1:]
	}
	if len(stream) != 0 {
		return nil, errHarnessReviewCheckout
	}
	return contents, nil
}

// The digest of each workspace file as the reviewer reads it now.
func (self *harnessReviewInput) hold(name string, data []byte) {
	if self.held == nil {
		self.held = harnessReviewedFiles{}
	}
	self.held[name] = sha256.Sum256(data)
}

// The test the Harness ran, for the reviewer: what it printed, with its exit code last, since a passing test may
// print nothing.
func harnessReviewTest(command string, output *harnessBashResult) harnessReviewEvidence {
	text := strings.TrimSpace(output.Stdout + "\n" + output.Stderr)
	if output.StdoutTruncated || output.StderrTruncated {
		text += "\nThe output past its first part is left out."
	}
	if output.ExitCode != nil {
		text = strings.TrimSpace(text + "\nexit code " + strconv.Itoa(*output.ExitCode))
	}
	return harnessReviewEvidence{Command: command, Output: text}
}
