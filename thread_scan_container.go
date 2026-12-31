//go:build !ios_extension && !sidecar_http

// The end-of-run check of an enclave (DESIGN-COMPUTE §36.8's scanner, §36.10): the repositories of its agents lie in
// the agents' container, where the daemon opens no path by name, so the search and the scan run in there.
//
//	worker    one process of the measured, read-only ur in the agents' namespaces, as QD-2070's Git worker is, with two
//	          pipes and nothing else: no credential, no socket, no network handle, no name of the person's. It searches
//	          one folder, scans each repository read-only (thread_scan.go) and answers names, counts and commit ids
//	untrusted the agents share the container with it, so its answer is their word. The daemon takes only the findings a
//	          scan can make, holds each to the bounds and forms of a scan's own, and files a repository whose answer
//	          breaks them unverified, which closes nothing
//	words     the worker has no list of the person's hidden values, so it answers more of a title and of a stash's message
//	          than a thread keeps, and the daemon reads them whole before it cuts them (§37.8's cut row)
//	refs      the worker reaches no remote: pushed and merged are judged by the remote-tracking refs as they stand,
//	          whose age each thread carries, as on a device without a connection (§36.8's pushed)
//	place     a thread names its repository by its path in the container, as the agent's thread_file does, so the
//	          finding and the filing of one thing are one thread
//	nothing   an agent that ran nothing in the container left nothing there, and is not scanned. Nor is a container that
//	          ended, or that has no measured ur to scan it, which is logged
//	time      a scan has its own share of the end check's time, since what an agent put in its way can hold it for good.
//	          One that starts no worker or runs out of that time leaves the folder filed unverified, until a later
//	          search of it reads

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

var (
	// There is no container to scan, or none with a measured ur to scan it.
	errThreadContainerWorker = errors.New("the agents' container ran no thread scan")
	// What the worker answered is no scan's.
	errThreadContainerAnswer = errors.New("the agents' container answered no valid thread scan")
	// The worker, or the scan of one repository in it, did not finish.
	errThreadContainerScan = errors.New("the agents' container could not finish the thread scan")
)

// What the worker writes before it reads anything, so a worker that never ran is no scan that failed.
const threadContainerReady = "ur-thread-scan\n"

// What the worker is asked: the scan of a folder, whose commit ids are those of threads this enclave filed before, or
// one step of the person's own decision on a thread's work (thread_container_work.go).
type threadContainerRequest struct {
	Folder   string               `json:"folder,omitempty"`
	Tips     []string             `json:"tips,omitempty"`
	Work     *threadContainerWork `json:"work,omitempty"`
	Settings *ThreadSettings      `json:"settings"`
}

// What the worker answers.
type threadContainerAnswer struct {
	Repositories []*threadContainerRepository `json:"repositories"`
	// The folder holds more repositories than ThreadScanSettings.RepositoryCount.
	More bool `json:"more,omitempty"`
}

// One repository's scan, commit ids in hex.
type threadContainerRepository struct {
	Repository    string                            `json:"repository"`
	DefaultBranch string                            `json:"default_branch,omitempty"`
	Unreadable    bool                              `json:"unreadable,omitempty"`
	Findings      []*threadContainerFinding         `json:"findings,omitempty"`
	Branches      map[string]string                 `json:"branches,omitempty"`
	Merged        map[string]*threadContainerMerged `json:"merged,omitempty"`
	Stashes       []string                          `json:"stashes,omitempty"`
	Worktrees     map[string]bool                   `json:"worktrees,omitempty"`
	Tips          map[string]*threadContainerTip    `json:"tips,omitempty"`
}

// One finding, which names no source, state or person.
type threadContainerFinding struct {
	What           ThreadWhat `json:"what"`
	Title          string     `json:"title"`
	Next           string     `json:"next,omitempty"`
	Branch         string     `json:"branch,omitempty"`
	Worktree       string     `json:"worktree,omitempty"`
	Message        string     `json:"message,omitempty"`
	Paths          []string   `json:"paths,omitempty"`
	Oid            string     `json:"oid,omitempty"`
	Count          uint32     `json:"count,omitempty"`
	AtRisk         bool       `json:"at_risk,omitempty"`
	RefsReadMillis int64      `json:"refs_read_ms,omitempty"`
	ActivityMillis int64      `json:"activity_ms,omitempty"`
	Fingerprint    []byte     `json:"fingerprint,omitempty"`
	Unverified     bool       `json:"unverified,omitempty"`
}

// The git evidence that a branch is merged.
type threadContainerMerged struct {
	Evidence ThreadEvidence `json:"evidence"`
	Text     string         `json:"text"`
}

// How one asked commit stands.
type threadContainerTip struct {
	Present    bool                   `json:"present,omitempty"`
	InDefault  bool                   `json:"in_default,omitempty"`
	Referenced bool                   `json:"referenced,omitempty"`
	Merged     *threadContainerMerged `json:"merged,omitempty"`
}

// The worker: scans the repositories under the request's folder and answers them, or does the one step it is asked.
// root is the container's own root, "/" in the container, and every path it takes or answers is one in the container.
func serveThreadContainer(ctx context.Context, root string, in io.Reader, out io.Writer) error {
	if _, err := io.WriteString(out, threadContainerReady); err != nil {
		return err
	}
	request := &threadContainerRequest{}
	if err := json.NewDecoder(in).Decode(request); err != nil {
		return err
	}
	if request.Settings == nil || request.Settings.Scan == nil || request.Settings.Scan.Git == nil {
		return errThreadContainerAnswer
	}
	request.Settings.Scan.containerRoot = root
	if request.Work != nil {
		return serveThreadContainerWork(ctx, root, request.Work, request.Settings, out)
	}
	if !threadContainerPath(request.Folder, request.Settings) {
		return errThreadContainerAnswer
	}
	tips := []EvsGitOid{}
	for _, text := range request.Tips {
		oid, err := evsGitOidDecodeHex([]byte(text))
		if err != nil {
			return err
		}
		tips = append(tips, oid)
	}
	scan := request.Settings.Scan
	search := *scan
	if request.Folder == "/" {
		// an agent with no folder of its own works anywhere in the container but the system's folders
		for _, folder := range scan.ContainerSkipFolders {
			search.SkipFolders = append(search.SkipFolders, filepath.Join(root, folder))
		}
	}
	found, err := ThreadFindRepositories(ctx, filepath.Join(root, request.Folder), request.Settings.FolderDepth, &search)
	if err != nil {
		return err
	}
	inside := func(name string) string {
		if within, err := filepath.Rel(root, name); err == nil && name != "" && (within == "." || filepath.IsLocal(within)) {
			return path.Join("/", filepath.ToSlash(within))
		}
		return name
	}
	answer := &threadContainerAnswer{Repositories: []*threadContainerRepository{}, More: scan.RepositoryCount < len(found)}
	read := map[string]bool{}
	for _, folder := range found[:min(len(found), scan.RepositoryCount)] {
		result, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: folder, Tips: tips, Settings: request.Settings,
			Words: func(text string, maxCharCount int) string {
				return threadTextCut(text, maxCharCount+scan.ContainerWordsCharCount)
			}})
		if err != nil {
			if ctx.Err() == nil && threadScanNoRepository(err) {
				continue
			}
			return err
		}
		if repository := inside(result.Repository); !read[repository] {
			// a linked worktree beside its repository is that repository's own scan
			read[repository] = true
			answer.Repositories = append(answer.Repositories, threadContainerRepositoryOf(repository, result, inside))
		}
	}
	return json.NewEncoder(out).Encode(answer)
}

// A scan as the worker answers it.
func threadContainerRepositoryOf(repository string, result *ThreadScanResult, inside func(string) string) *threadContainerRepository {
	answer := &threadContainerRepository{Repository: repository, DefaultBranch: result.DefaultBranch, Unreadable: result.Unverified != nil,
		Branches: map[string]string{}, Merged: map[string]*threadContainerMerged{}, Worktrees: map[string]bool{}, Tips: map[string]*threadContainerTip{}}
	if answer.Unreadable {
		return answer
	}
	merged := func(close *ThreadClose) *threadContainerMerged {
		if close == nil {
			return nil
		}
		return &threadContainerMerged{Evidence: close.Evidence, Text: close.Text}
	}
	for _, thread := range result.Findings {
		where := &thread.Where
		finding := &threadContainerFinding{What: thread.What, Title: thread.Title, Next: thread.Next, Branch: where.Branch, Worktree: inside(where.Worktree),
			Message: where.Message, Paths: where.Paths, Count: where.Count, AtRisk: where.AtRisk, RefsReadMillis: where.RefsReadMillis,
			ActivityMillis: thread.ActivityMillis, Fingerprint: where.Fingerprint, Unverified: thread.Unverified}
		if where.Oid != nil {
			finding.Oid = where.Oid.String()
		}
		answer.Findings = append(answer.Findings, finding)
	}
	for name, oid := range result.Branches {
		answer.Branches[name] = oid.String()
	}
	for name, close := range result.Merged {
		answer.Merged[name] = merged(close)
	}
	for oid := range result.Stashes {
		answer.Stashes = append(answer.Stashes, oid.String())
	}
	slices.Sort(answer.Stashes)
	for name, clean := range result.Worktrees {
		answer.Worktrees[inside(name)] = clean
	}
	for oid, tip := range result.Tips {
		if tip.Present {
			answer.Tips[oid.String()] = &threadContainerTip{Present: true, InDefault: tip.InDefault, Referenced: tip.Referenced, Merged: merged(tip.Merged)}
		}
	}
	return answer
}

// An absolute path in the container, clean and printable.
func threadContainerPath(name string, settings *ThreadSettings) bool {
	return path.IsAbs(name) && path.Clean(name) == name && !strings.Contains(name, "\\") && threadTextValid(name, settings.WhereMaxCharCount)
}

// Asks the container for the scan of every repository under folder, and holds its answer to a scan's own forms. tips
// are the commits of the threads known of a repository, which its result alone names. words cuts what a finding says, as
// ThreadScanArgs.Words, nil for threadTextCut.
func threadContainerScans(ctx context.Context, container threadContainerWorker, folder string, tips func(repository string) []EvsGitOid, all []EvsGitOid, settings *ThreadSettings, nowMillis int64, words func(text string, maxCharCount int) string) ([]*ThreadScanResult, error) {
	settings = threadSettingsOr(settings)
	if words == nil {
		words = threadTextCut
	}
	request := &threadContainerRequest{Folder: folder, Settings: threadContainerSettings(settings)}
	for _, oid := range all {
		request.Tips = append(request.Tips, oid.String())
	}
	content, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	limit := settings.Scan.ContainerAnswerByteCount
	life, cancel := context.WithTimeout(ctx, settings.Scan.ContainerScanTimeout)
	defer cancel()
	output, err := container.threadContainerRun(life, content, limit)
	answered, ready := bytes.CutPrefix(output, []byte(threadContainerReady))
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if errors.Is(err, errThreadContainerWorker) {
		return nil, err
	}
	unverified := func(repository string, cause error) *ThreadScanResult {
		return threadScanUnreadable(repository, repository, cause, settings)
	}
	if err != nil || !ready {
		return []*ThreadScanResult{unverified(folder, errThreadContainerScan)}, nil
	}
	answer := &threadContainerAnswer{}
	if limit < int64(len(output)) || json.Unmarshal(answered, answer) != nil || settings.Scan.RepositoryCount < len(answer.Repositories) {
		return []*ThreadScanResult{unverified(folder, errThreadContainerAnswer)}, nil
	}
	scans := []*ThreadScanResult{}
	read := map[string]bool{}
	for _, repository := range answer.Repositories {
		if repository == nil || !threadContainerPath(repository.Repository, settings) || read[repository.Repository] {
			// it names no repository a thread could
			return []*ThreadScanResult{unverified(folder, errThreadContainerAnswer)}, nil
		}
		read[repository.Repository] = true
		if repository.Unreadable {
			scans = append(scans, unverified(repository.Repository, errThreadContainerScan))
			continue
		}
		result, err := repository.result(tips(repository.Repository), settings, nowMillis, words)
		if err != nil {
			result = unverified(repository.Repository, err)
		}
		scans = append(scans, result)
	}
	if answer.More && !read[folder] {
		scans = append(scans, unverified(folder, fmt.Errorf("more than %d repositories", settings.Scan.RepositoryCount)))
	}
	return scans, nil
}

// The scan the container answered for one repository, or an error where any part of it is none a scan makes.
func (self *threadContainerRepository) result(tips []EvsGitOid, settings *ThreadSettings, nowMillis int64, words func(text string, maxCharCount int) string) (*ThreadScanResult, error) {
	scan := settings.Scan
	branch := func(name string) bool {
		return GitCheckRefName(GitBranchPrefix+name) == nil && threadTextValid(name, settings.WhereMaxCharCount)
	}
	// each worktree, branch and stash is one finding at most, and each worktree a detached head's beside its changes
	if self.DefaultBranch != "" && !branch(self.DefaultBranch) || scan.BranchCount < len(self.Branches) || len(self.Branches) < len(self.Merged) ||
		scan.StashCount < len(self.Stashes) || scan.WorktreeCount < len(self.Worktrees) ||
		2*len(self.Worktrees)+len(self.Branches)+len(self.Stashes) < len(self.Findings) {
		return nil, errThreadContainerAnswer
	}
	result := &ThreadScanResult{Repository: self.Repository, Container: true, DefaultBranch: self.DefaultBranch, Branches: map[string]EvsGitOid{},
		Merged: map[string]*ThreadClose{}, ClosedPulls: map[string]*ThreadClose{}, closedHeads: map[string]*threadClosedHead{},
		Stashes: map[EvsGitOid]bool{}, Worktrees: map[string]bool{}, Tips: map[EvsGitOid]ThreadTipState{}}
	merged := func(held *threadContainerMerged) (*ThreadClose, error) {
		if held == nil {
			return nil, errThreadContainerAnswer
		}
		switch held.Evidence {
		case ThreadEvidenceReachable, ThreadEvidencePatchIds, ThreadEvidenceDiffPatchId:
		default:
			// a pull request, an answer and a person's own choice are read elsewhere, never in the container
			return nil, errThreadContainerAnswer
		}
		if held.Text == "" || !threadTextValid(held.Text, settings.WhyMaxCharCount) {
			return nil, errThreadContainerAnswer
		}
		return &ThreadClose{By: ThreadCloserEvidence, Evidence: held.Evidence, Text: held.Text}, nil
	}
	for name, text := range self.Branches {
		oid, err := evsGitOidDecodeHex([]byte(text))
		if err != nil || !branch(name) {
			return nil, errThreadContainerAnswer
		}
		result.Branches[name] = oid
	}
	for name, held := range self.Merged {
		close, err := merged(held)
		if _, stands := result.Branches[name]; err != nil || !stands {
			return nil, errThreadContainerAnswer
		}
		result.Merged[name] = close
	}
	for _, text := range self.Stashes {
		oid, err := evsGitOidDecodeHex([]byte(text))
		if err != nil {
			return nil, errThreadContainerAnswer
		}
		result.Stashes[oid] = true
	}
	for name, clean := range self.Worktrees {
		if !threadContainerPath(name, settings) {
			return nil, errThreadContainerAnswer
		}
		result.Worktrees[name] = clean
	}
	for _, oid := range tips {
		state := ThreadTipState{}
		if held := self.Tips[oid.String()]; held != nil {
			state = ThreadTipState{Present: held.Present, InDefault: held.InDefault, Referenced: held.Referenced}
			if held.Merged != nil {
				close, err := merged(held.Merged)
				if err != nil {
					return nil, err
				}
				state.Merged = close
			}
		}
		result.Tips[oid] = state
	}
	open := map[string]bool{}
	for _, finding := range self.Findings {
		thread, err := finding.thread(result, settings, nowMillis, words)
		if err != nil {
			return nil, err
		}
		result.Findings = append(result.Findings, thread)
		if thread.What == ThreadWhatUncommitted || thread.What == ThreadWhatWorktree {
			open[thread.Where.Worktree] = true
		}
	}
	for name, clean := range result.Worktrees {
		// a worktree that holds something open says what
		if clean == open[name] {
			return nil, errThreadContainerAnswer
		}
	}
	return result, nil
}

// The thread one answered finding is, or an error where no scan would find it.
func (self *threadContainerFinding) thread(scan *ThreadScanResult, settings *ThreadSettings, nowMillis int64, words func(text string, maxCharCount int) string) (*Thread, error) {
	if self == nil || self.RefsReadMillis < 0 || self.ActivityMillis < 0 {
		return nil, errThreadContainerAnswer
	}
	more := settings.Scan.ContainerWordsCharCount
	if !threadTextValid(self.Title, settings.TitleMaxCharCount+more) || !threadTextValid(self.Next, settings.NextMaxCharCount+more) ||
		!threadTextValid(self.Message, settings.WhereMaxCharCount+more) {
		return nil, errThreadContainerAnswer
	}
	thread := &Thread{Kind: ThreadKindWork, What: self.What, State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson,
		Title: words(self.Title, settings.TitleMaxCharCount), Next: words(self.Next, settings.NextMaxCharCount),
		Where: ThreadWhere{Repository: scan.Repository, Branch: self.Branch, Worktree: self.Worktree, Message: words(self.Message, settings.WhereMaxCharCount), Paths: self.Paths,
			Count: self.Count, AtRisk: self.AtRisk, RefsReadMillis: min(self.RefsReadMillis, nowMillis), Fingerprint: self.Fingerprint},
		// a time to come would keep the thread from ever aging
		ActivityMillis: min(self.ActivityMillis, nowMillis), Unverified: self.Unverified}
	if self.Oid != "" {
		oid, err := evsGitOidDecodeHex([]byte(self.Oid))
		if err != nil {
			return nil, errThreadContainerAnswer
		}
		thread.Where.Oid = &oid
	}
	where := &thread.Where
	if where.Worktree != "" && !threadContainerPath(where.Worktree, settings) || where.Branch != "" && GitCheckRefName(GitBranchPrefix+where.Branch) != nil ||
		math.MaxInt32 < int64(where.Count) {
		return nil, errThreadContainerAnswer
	}
	_, worktree := scan.Worktrees[where.Worktree]
	named := false
	switch thread.What {
	case ThreadWhatUncommitted, ThreadWhatWorktree:
		named = worktree
	case ThreadWhatUnpushed, ThreadWhatUnmerged:
		tip, stands := scan.Branches[where.Branch]
		named = stands && where.Oid != nil && *where.Oid == tip && (where.Worktree == "" || worktree)
	case ThreadWhatStash:
		named = where.Oid != nil && scan.Stashes[*where.Oid]
	}
	if !named {
		return nil, errThreadContainerAnswer
	}
	checked := thread.Clone()
	checked.Id = NewId()
	if checked.validate(settings) != nil {
		return nil, errThreadContainerAnswer
	}
	return thread, nil
}

// The folder an agent whose commands run in directory works in: the conventional one, a later step's own checkout being
// a copy of it, else the container's root.
func threadContainerFolder(directory string) string {
	if directory == "" {
		return "/"
	}
	return harnessAttemptSource
}

// The commits of the counted threads device's container holds, those of one repository and all of them.
func threadContainerTips(known []*ThreadVersion, device Id) (tips func(repository string) []EvsGitOid, all []EvsGitOid) {
	held := map[string][]EvsGitOid{}
	for _, version := range known {
		thread := version.Thread
		if thread.State.Counted() && thread.Where.Oid != nil && path.IsAbs(thread.Where.Repository) && !threadElsewhere(version, device) {
			key := threadRepositoryKey(thread.Where.Repository)
			held[key] = append(held[key], *thread.Where.Oid)
			if !slices.Contains(all, *thread.Where.Oid) {
				all = append(all, *thread.Where.Oid)
			}
		}
	}
	return func(repository string) []EvsGitOid { return held[threadRepositoryKey(repository)] }, all
}

// The repositories the agent's commands could have left work in, scanned in the container.
func (self *harnessAgent) threadsScanContainer(ctx context.Context) []*ThreadScanResult {
	container, ok := self.harness.container.(threadContainerWorker)
	if !ok || self.spec != nil && self.spec.attemptDir != "" || !slices.Contains(self.run.TaintReasons(), harnessContainerTaint) {
		// a parallel attempt's copy is removed with it, and what it changed is its judge's
		return nil
	}
	folder := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return threadContainerFolder(self.enclaveDir)
	}()
	store := self.harness.threads.store
	device := threadDeviceOf(store)
	known, _ := store.List(ctx)
	tips, all := threadContainerTips(known, device)
	runId := self.run.Id()
	scans, err := threadContainerScans(ctx, container, folder, tips, all, store.Settings(), store.Now().UnixMilli(), threadScanWords(store, &runId))
	if err != nil {
		self.harness.log.Warningf("[harness]the end check read no repository in the container: %v", err)
		return nil
	}
	for _, scan := range scans {
		if scan.Unverified != nil {
			self.harness.log.Warningf("[harness]the end check could not read a repository in the container: %v", scan.Unverified)
		}
	}
	return append(scans, threadContainerCleared(folder, scans, known, device)...)
}

// What the search of folder says of the places an earlier one could not read and this one found no repository at: the
// folder itself, or a repository removed since. Nothing where this search failed too, or stopped at its bound.
func threadContainerCleared(folder string, scans []*ThreadScanResult, known []*ThreadVersion, device Id) []*ThreadScanResult {
	read := map[string]bool{}
	for _, scan := range scans {
		if scan.Unverified != nil && scan.Repository == folder {
			return nil
		}
		read[scan.Repository] = true
	}
	cleared := []*ThreadScanResult{}
	for _, version := range known {
		thread := version.Thread
		place := thread.Where.Repository
		if !thread.State.Counted() || thread.What != ThreadWhatUnreadable || threadElsewhere(version, device) || read[place] ||
			place != folder && !strings.HasPrefix(place, strings.TrimSuffix(folder, "/")+"/") {
			continue
		}
		read[place] = true
		cleared = append(cleared, &ThreadScanResult{Repository: place, Container: true, Folder: true})
	}
	return cleared
}

// The scan of one repository an agent's work in the container named, nil where the container answers none.
func (self *harnessAgent) threadsScanContained(ctx context.Context, repository string, known []*ThreadVersion) *ThreadScanResult {
	container, ok := self.harness.container.(threadContainerWorker)
	store := self.harness.threads.store
	if !ok || !threadContainerPath(repository, store.Settings()) {
		return nil
	}
	tips, all := threadContainerTips(known, threadDeviceOf(store))
	runId := self.run.Id()
	scans, err := threadContainerScans(ctx, container, repository, tips, all, store.Settings(), store.Now().UnixMilli(), threadScanWords(store, &runId))
	at := slices.IndexFunc(scans, func(scan *ThreadScanResult) bool { return scan.Repository == repository })
	if err != nil || at < 0 || scans[at].Unverified != nil {
		return nil
	}
	return scans[at]
}
