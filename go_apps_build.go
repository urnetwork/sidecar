//go:build !ios_extension && !sidecar_http

// Building a Go app, and what the person sees before its file runs (DESIGN-COMPUTE.md §58.2, §58.3, §58.6; DESIGN-UI
// T73, T74). The source is read from the storage as it stands, built on this device, and the file is written beside
// the source as <folder>.wasm, so that another device can fetch it. A build that fails leaves the last file as it is.
//
// A new file has no permission. The review names what it can use at all, what changed in the source since the file that
// ran before, and what that one was allowed, for the person to keep: only a person's run keeps any of it.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"path"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// One fault in a Go app's source, or in a module's.
type GoAppFault struct {
	// in the folder; a module's as module@version/path; empty when no file is at fault
	Path     string `json:"path,omitempty"`
	InModule bool   `json:"in_module,omitempty"`
	// from 1, 0 when not known
	Line    int64  `json:"line,omitempty"`
	Column  int64  `json:"column,omitempty"`
	Message string `json:"message"`
	// a package that no module of the go.mod has
	MissingImport string `json:"missing_import,omitempty"`
}

// The build that is out, or how the last one here ended.
type GoAppBuild struct {
	// Empty when none is out. GoAppPhasePrepare while the Go app's Building is false: nobody builds it, and its page made
	// the compiler begin to get ready
	Phase      string `json:"phase,omitempty"`
	DoneCount  int64  `json:"done_count,omitempty"`
	TotalCount int64  `json:"total_count,omitempty"`
	// what the first build here brings before it starts, below zero while that isn't known
	ToolsByteCount int64 `json:"tools_byte_count,omitempty"`
	// that comes from URnetwork past the store of this app, which hasn't checked it
	ToolsOutsideStore bool `json:"tools_outside_store,omitempty"`
	// why nothing can be built on this device, GoAppCannotBuildEngine or GoAppCannotBuildTools
	CannotBuild    string        `json:"cannot_build,omitempty"`
	Faults         []*GoAppFault `json:"faults,omitempty"`
	MissingModules []string      `json:"missing_modules,omitempty"`
	ErrorText      string        `json:"error_text,omitempty"`
	// why the compiler didn't come, a GoAppToolsError* value: ErrorText says it in the core's words
	ToolsError string `json:"tools_error,omitempty"`
	// the source isn't what the last file was built from
	SourceMoved bool `json:"source_moved,omitempty"`
	// the file that a build which ended well wrote
	Sha256 string `json:"sha256,omitempty"`
}

// A build here, under the manager's state lock.
type goAppBuilding struct {
	cancel context.CancelFunc
	// closed once it is over
	done  chan struct{}
	shown GoAppBuild
	// the agent's run that asked for it, zero for the person
	runId Id
	// that agent waited for it and went on before its end, so its next call gets the end and builds nothing
	unread bool
}

// A Go app's source as it stood when it was read.
type goAppSource struct {
	files []*GoAppSourceFile
	bytes goAppFiles
	// a file of it came from outside the network's own people, or from a run that read such a file
	untrusted bool
	// a file of it holds a connected service's data, which only some models may read
	limitedUse bool
}

// Whether what a build of it answers can hold somebody else's words: a fault quotes the source it is in, and one in a
// module quotes that. Only a module that go.mod requires is in a build, as an agent adds none.
func (self *goAppSource) quotesOutside() bool {
	if self.untrusted {
		return true
	}
	for line := range strings.Lines(string(self.bytes["go.mod"])) {
		if strings.HasPrefix(strings.TrimSpace(line), "require") {
			return true
		}
	}
	return false
}

// The source's files, none for no source.
func (self *goAppSource) list() []*GoAppSourceFile {
	if self == nil {
		return nil
	}
	return self.files
}

// Whether the source isn't what file was built from. The build's own go.mod and go.sum are in what it was built from.
func (self *goAppSource) moved(file *GoAppFile) bool {
	if self == nil {
		return false
	}
	return !slices.EqualFunc(self.files, file.Source, func(a *GoAppSourceFile, b *GoAppSourceFile) bool {
		return a.Path == b.Path && a.Sha256 == b.Sha256
	})
}

// The name of the file that a build writes into its source folder.
func (self *goAppRecord) fileName() string {
	return self.Name + ".wasm"
}

// Reads a Go app's source and nothing else of its folder (go_app_source.go). ErrGoAppUnknown where it has no go.mod.
func (self *GoApps) readSource(ctx context.Context, repoId Id, folder string) (*goAppSource, error) {
	network := self.network()
	if !goAppSourceKind(network.design().RepoKind(repoId)) {
		return nil, ErrGoAppUnknown
	}
	if err := harnessDesignAllow(network.design(), self.parts.clock.Now(), harnessDesignRepoAccess(repoId, protocol.AclAction_ACL_ACTION_READ)); err != nil {
		return nil, err
	}
	repo := network.evsRepo(repoId)
	if repo == nil {
		return nil, ErrGoAppUnavailable
	}
	deviceId, _, err := self.parts.thisDevice()
	if err != nil {
		return nil, err
	}
	source := &goAppSource{files: []*GoAppSourceFile{}, bytes: goAppFiles{}}
	byteCount := 0
	embeds, otherNames := []goAppEmbed{}, []string{}
	readFile := func(name string) error {
		if self.parts.settings.SourceFileCount <= len(source.files) {
			return goAppRefusal(GoAppRefusedFailed, "the folder has too many files for a Go app", nil)
		}
		content, info, err := readGoAppEvsFile(ctx, repo, strings.Trim(folder+"/"+name, "/"), max(0, self.parts.settings.SourceByteCount-byteCount))
		if errors.Is(err, ErrEvsReadTooLarge) {
			return goAppRefusal(GoAppRefusedFailed, "the folder is too large for a Go app's source", err)
		}
		if err != nil {
			return err
		}
		byteCount += len(content)
		source.bytes[name] = content
		source.untrusted = source.untrusted || harnessEvsTrust(info, deviceId) == harnessDesignTrustUntrusted
		source.limitedUse = source.limitedUse || info.Provenance.MarksLimitedUse()
		source.files = append(source.files, &GoAppSourceFile{Path: name, Version: goAppEvsVersion(info), Sha256: goAppSha256(content), ByteCount: int64(len(content))})
		embeds = append(embeds, goAppEmbeds(name, content)...)
		return nil
	}
	var read func(within string) error
	read = func(within string) error {
		listing, err := repo.List(ctx, &EvsReadArgs{Path: strings.Trim(folder+"/"+within, "/"), NoWait: true})
		if err != nil {
			return err
		}
		for _, entry := range listing.Entries {
			name := path.Join(within, string(entry.Name))
			if entry.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
				if string(entry.Name) != ".git" {
					if err := read(name); err != nil {
						return err
					}
				}
				continue
			}
			// what earlier builds wrote
			if strings.HasSuffix(name, ".wasm") || name == harnessEvsIndexName {
				continue
			}
			if !goAppSourceName(name) {
				otherNames = append(otherNames, name)
				continue
			}
			if err := readFile(name); err != nil {
				return err
			}
		}
		return nil
	}
	if err := read(""); err != nil {
		if errors.Is(err, ErrEvsPathAbsent) {
			return nil, ErrGoAppUnknown
		}
		return nil, err
	}
	if source.bytes["go.mod"] == nil {
		return nil, ErrGoAppUnknown
	}
	for _, name := range otherNames {
		if slices.ContainsFunc(embeds, func(embed goAppEmbed) bool { return embed.names(name) }) {
			if err := readFile(name); err != nil {
				return nil, err
			}
		}
	}
	slices.SortFunc(source.files, func(a *GoAppSourceFile, b *GoAppSourceFile) int { return strings.Compare(a.Path, b.Path) })
	return source, nil
}

// Builds a Go app, in the background: Follow tells of it, and the page shows it. addModules first adds the modules of
// packages that go.mod has none for, which is the person's to ask. agent is nil for the person; its run is tainted
// first where the build's answer can hold words from outside, and ends the build with it (go_apps_agent.go). A build that
// is out already goes on, and an agent is refused where that one isn't its own.
func (self *GoApps) Build(ctx context.Context, key string, addModules bool, agent *GoAppAgentRun) error {
	_, err := self.beginBuild(ctx, key, addModules, agent)
	return err
}

// Build, with the build that is out then.
func (self *GoApps) beginBuild(ctx context.Context, key string, addModules bool, agent *GoAppAgentRun) (*goAppBuilding, error) {
	if err := goAppPersonCalls(ctx); err != nil {
		return nil, err
	}
	if agent != nil {
		if err := agent.stands(); err != nil {
			return nil, err
		}
		if addModules {
			return nil, goAppRefusal(GoAppRefusedNotAllowed, "an agent doesn't add modules to a Go app", nil)
		}
	}
	builder := self.theHost().Builder
	if builder == nil {
		return nil, ErrGoAppNoEngine
	}
	_, toolsByteCount := builder.GoAppToolchain()
	if agent != nil && toolsByteCount != 0 {
		return nil, goAppRefusal(GoAppRefusedNotAllowed, "the first build here downloads Go's compiler, so the person has to make it", nil)
	}
	record, err := self.record(ctx, key)
	if err != nil {
		return nil, err
	}
	if agent != nil {
		if err := self.admitAgentFolder(ctx, record, agent, true); err != nil {
			return nil, err
		}
	}
	source, err := self.readSource(ctx, record.RepoId, record.Folder)
	if err != nil {
		return nil, err
	}
	runId := Id{}
	if agent != nil {
		runId = agent.Run.Id()
		if err := self.admitAgentSource(ctx, record, source); err != nil {
			return nil, err
		}
		if err := source.reach(ctx, agent); err != nil {
			return nil, err
		}
	}
	buildCtx, cancel := context.WithCancel(self.ctx)
	building := &goAppBuilding{cancel: cancel, done: make(chan struct{}), runId: runId, shown: GoAppBuild{Phase: GoAppPhaseModules, ToolsByteCount: toolsByteCount}}
	if 0 < toolsByteCount {
		building.shown.Phase = GoAppPhaseTools
	}
	out := func() *goAppBuilding {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if out := self.keyBuilds[key]; out != nil && (out.shown.Phase != "" || out.unread && out.runId == runId && out.shown.isOf(record, source)) {
			return out
		}
		self.keyBuilds[key] = building
		return nil
	}()
	if out != nil {
		cancel()
		if agent != nil && out.runId != runId {
			return nil, goAppRefusal(GoAppRefusedNotAllowed, "somebody else builds this Go app now", nil)
		}
		return out, nil
	}
	if agent != nil {
		go self.endWithAgent(agent, building.done, cancel)
	}
	self.notify(key, false)
	go func() {
		defer close(building.done)
		defer cancel()
		ended := self.build(buildCtx, builder, record, source, addModules, agent, building)
		self.stateLock.Lock()
		building.shown = *ended
		self.stateLock.Unlock()
		self.notify(key, false)
	}()
	return building, nil
}

// Whether the build made the Go app's last file of this very source.
func (self *GoAppBuild) isOf(record *goAppRecord, source *goAppSource) bool {
	return self.Sha256 != "" && record.File != nil && record.File.Sha256 == self.Sha256 && !source.moved(record.File)
}

// Builds and writes what it came to, and answers how it ended.
func (self *GoApps) build(ctx context.Context, builder GoAppBuilder, record *goAppRecord, source *goAppSource, addModules bool, agent *GoAppAgentRun, building *goAppBuilding) *GoAppBuild {
	built, err := builder.BuildGoApp(ctx, &GoAppBuildRun{Source: source.bytes, AddModules: addModules, Offline: agent != nil, Progress: func(progress *GoAppBuildProgress) {
		moved := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if building.shown.Phase == "" {
				return false
			}
			building.shown.Phase, building.shown.DoneCount, building.shown.TotalCount = progress.Phase, progress.DoneCount, progress.TotalCount
			return true
		}()
		if moved {
			self.notify(record.Key, false)
		}
	}})
	faults, modules := &GoAppSourceError{}, &GoAppModulesError{}
	switch {
	case ctx.Err() != nil:
		// the person ended it, so there is nothing to say
		return &GoAppBuild{}
	case errors.As(err, &faults):
		return &GoAppBuild{Faults: faults.Faults}
	case errors.As(err, &modules):
		return &GoAppBuild{MissingModules: modules.Modules}
	case err != nil:
		return &GoAppBuild{ErrorText: err.Error(), ToolsError: goAppToolsErrorOf(err)}
	}
	if agent != nil {
		// what it may do here is asked again right before the first write
		if err := self.admitAgentFolder(ctx, record, agent, true); err != nil {
			return &GoAppBuild{ErrorText: err.Error()}
		}
	}
	if err := self.keepBuilt(ctx, record, source, built, agent); err != nil {
		return &GoAppBuild{ErrorText: "the file was built and couldn't be kept: " + err.Error()}
	}
	return &GoAppBuild{Sha256: goAppSha256(built.File)}
}

// Writes the file and what the build changed beside the source, each on the version that was read, and then the Go
// app's own file, which makes it the one to run. In a git repository what the build changed, go.mod and go.sum, is
// committed, and the file goes to the person's vault.
func (self *GoApps) keepBuilt(ctx context.Context, record *goAppRecord, source *goAppSource, built *GoAppBuilt, agent *GoAppAgentRun) error {
	repo := self.network().evsRepo(record.RepoId)
	if repo == nil {
		return ErrGoAppUnavailable
	}
	args := func(filePath string, version string) *EvsWriteArgs {
		write := &EvsWriteArgs{Path: filePath}
		goAppEvsBase(write, version)
		if agent != nil {
			agentId := agent.Run.AgentId()
			write.AgentId, write.Tainted, write.LimitedUse = &agentId, agent.Run.Tainted(), agent.Run.LimitedUse()
		}
		return write
	}
	label := ""
	if agent != nil {
		label = agent.Name
	}
	files := []*GoAppSourceFile{}
	for _, file := range source.files {
		copied := *file
		files = append(files, &copied)
	}
	names := []string{}
	for name := range built.ChangedFiles {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		content := built.ChangedFiles[name]
		at := slices.IndexFunc(files, func(file *GoAppSourceFile) bool { return file.Path == name })
		if at < 0 {
			files = append(files, &GoAppSourceFile{Path: name})
			at = len(files) - 1
		} else if files[at].Sha256 == goAppSha256(content) {
			continue
		}
		result, err := writeGoAppEvsFile(ctx, repo, args(strings.Trim(record.Folder+"/"+name, "/"), files[at].Version), content, name+", as the build of "+record.Name+" changed it", label)
		if err != nil {
			return err
		}
		files[at].Version, files[at].Sha256, files[at].ByteCount = goAppEvsWritten(result), goAppSha256(content), int64(len(content))
	}
	slices.SortFunc(files, func(a *GoAppSourceFile, b *GoAppSourceFile) int { return strings.Compare(a.Path, b.Path) })

	write := func(repo goAppEvsRepo, filePath string) (*EvsWriteResult, error) {
		version := ""
		if info, err := repo.ReadQueued(ctx, &EvsReadArgs{Path: filePath, NoWait: true}, discardWriter{}); err == nil {
			version = goAppEvsVersion(info)
		} else if !errors.Is(err, ErrEvsPathAbsent) {
			return nil, err
		}
		file := args(filePath, version)
		file.Content, file.Size = bytes.NewReader(built.File), int64(len(built.File))
		return repo.Write(ctx, file)
	}
	filePath, inVault := strings.Trim(record.Folder+"/"+record.fileName(), "/"), record.File != nil && record.File.InVault
	result, err := (*EvsWriteResult)(nil), ErrEvsGitRef
	if !inVault {
		result, err = write(repo, filePath)
	}
	if errors.Is(err, ErrEvsGitRef) {
		// a folder that was a git repository at the last build is one for good
		filePath, inVault = goAppBuiltPath(record.Key), true
		vault, vaultErr := self.network().vaultRepo()
		if vaultErr != nil {
			return vaultErr
		}
		result, err = write(vault, filePath)
	}
	if err != nil {
		return err
	}
	file := &GoAppFile{Sha256: goAppSha256(built.File), ByteCount: int64(len(built.File)), GoVersion: built.GoVersion, BuiltAtMillis: self.parts.clock.Now().UnixMilli(),
		Path: filePath, InVault: inVault, Version: goAppEvsWritten(result), Source: files, Areas: []string{}}
	for _, module := range built.Modules {
		if area, ok := strings.CutPrefix(module, goAppModulePrefix); ok && area != "rt" && area != "pipe" && !slices.Contains(file.Areas, area) {
			file.Areas = append(file.Areas, area)
		}
	}
	if agent != nil {
		file.AgentName = agent.Name
	}
	self.keepFile(file.Sha256, built.File)
	_, err = self.changeRecord(ctx, record.Key, func(record *goAppRecord) error {
		record.File = file
		return nil
	})
	return err
}

// Takes what is written to it and keeps none of it.
type discardWriter struct{}

// See io.Writer.
func (self discardWriter) Write(content []byte) (int, error) {
	return len(content), nil
}

// Ends a build that is out, and the compiler's preparation where the Go app's page shows it. One that is over already is
// as wanted.
func (self *GoApps) CancelBuild(ctx context.Context, key string) error {
	if err := goAppPersonCalls(ctx); err != nil {
		return err
	}
	building := func() *goAppBuilding {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.keyBuilds[key]
	}()
	if building != nil {
		building.cancel()
	}
	self.cancelPreparing(key)
	return nil
}

// Ends the agent's own build and no other.
func (self *GoApps) CancelBuildForAgent(ctx context.Context, key string, agent *GoAppAgentRun) error {
	if err := goAppPersonCalls(ctx); err != nil {
		return err
	}
	self.stateLock.Lock()
	building := self.keyBuilds[key]
	self.stateLock.Unlock()
	if building == nil || agent == nil || building.runId != agent.Run.Id() {
		return goAppRefusal(GoAppRefusedGone, "this agent builds no such Go app", nil)
	}
	building.cancel()
	return nil
}

// How the build that the agent asked for goes, or ended. Its run was tainted before it began, where that was due.
func (self *GoApps) BuildForAgent(ctx context.Context, key string, agent *GoAppAgentRun) (*GoAppBuild, error) {
	if err := goAppPersonCalls(ctx); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	building := self.keyBuilds[key]
	if building == nil || agent == nil || building.runId != agent.Run.Id() {
		return nil, goAppRefusal(GoAppRefusedGone, "this agent built no such Go app", nil)
	}
	shown := building.shown
	return &shown, nil
}

// Whether a build of the Go app is out here.
func (self *GoApps) isBuilding(key string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	building := self.keyBuilds[key]
	return building != nil && building.shown.Phase != ""
}

// The Go apps with a build that is out or whose end is still shown, in the keys' order.
func (self *GoApps) buildingKeys() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	keys := []string{}
	for key := range self.keyBuilds {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// The build that is out or how the last one here ended, never nil: a page asks whether the source moved.
func (self *GoApps) buildOf(key string) *GoAppBuild {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	shown := &GoAppBuild{}
	if building := self.keyBuilds[key]; building != nil {
		*shown = building.shown
	}
	if builder := self.host.Builder; builder != nil && shown.Phase == "" {
		// also after a build that ended: the person may have removed the compiler since, and is asked again
		_, shown.ToolsByteCount = builder.GoAppToolchain()
	}
	if outside, ok := self.host.Builder.(GoAppBuilderOutsideStore); ok {
		shown.ToolsOutsideStore = outside.GoAppToolsOutsideStore()
	}
	if preparing := self.preparing; preparing != nil && preparing.keys[key] && shown.Phase == "" {
		shown.Phase, shown.DoneCount, shown.TotalCount = preparing.shown.Phase, preparing.shown.DoneCount, preparing.shown.TotalCount
	}
	if limit, ok := self.host.Builder.(GoAppBuilderLimit); ok && shown.Phase == "" {
		shown.CannotBuild = limit.GoAppCannotBuild()
	}
	return shown
}

// Says that what the host's builder answers of its toolchain has changed, so that a page that shows it reads it again.
// The builder may call it from any goroutine but the one that asked it.
func (self *GoApps) BuilderChanged() {
	self.notify("", false)
}

// How a file of the source differs from the one that the file before was built from.
const (
	GoAppChangeAdded   = "added"
	GoAppChangeChanged = "changed"
	GoAppChangeRemoved = "removed"
)

// One file of the source that isn't as the person last saw it.
type GoAppChange struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
	// what it was and what it is, empty where a version can't be read any more or isn't text
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// What the person sees before a file runs that they haven't run before.
type GoAppReview struct {
	// of all of it, for Run
	Digest string `json:"digest"`
	// nothing is to be seen: the person ran this file before
	Seen  bool     `json:"seen,omitempty"`
	Areas []string `json:"areas"`
	// another file ran before this one
	Rebuilt bool           `json:"rebuilt,omitempty"`
	Changes []*GoAppChange `json:"changes,omitempty"`
	// what that one was allowed
	Permissions []*GoAppPermission `json:"permissions,omitempty"`
	AgentName   string             `json:"agent_name,omitempty"`
}

// The most of one file that a review shows.
const goAppReviewFileByteCount = 256 * 1024

// What the person sees before the Go app's last file runs.
func (self *GoApps) Review(ctx context.Context, key string) (*GoAppReview, error) {
	if err := goAppPersonCalls(ctx); err != nil {
		return nil, err
	}
	record, err := self.record(ctx, key)
	if err != nil {
		return nil, err
	}
	review, err := self.review(ctx, record)
	if err != nil {
		return nil, err
	}
	// after the digest, which a device's new name doesn't change
	review.Permissions = self.shownPermissions(ctx, &GoAppGrants{Permissions: review.Permissions})
	return review, nil
}

// What the person sees before the record's file runs.
func (self *GoApps) review(ctx context.Context, record *goAppRecord) (*GoAppReview, error) {
	if record.File == nil {
		return nil, goAppRefusal(GoAppRefusedGone, "there is no file yet: build it first", nil)
	}
	grants, err := self.grants(ctx, record.Key, record.File.Sha256)
	if err != nil {
		return nil, err
	}
	review := &GoAppReview{Seen: grants.Seen, Areas: slices.Clone(record.File.Areas), AgentName: record.File.AgentName}
	if before := record.Ran; !grants.Seen && before != nil && before.Sha256 != record.File.Sha256 {
		review.Rebuilt = true
		held, err := self.grants(ctx, record.Key, before.Sha256)
		if err != nil {
			return nil, err
		}
		review.Permissions = held.standing(self.parts.clock.Now())
		if review.Changes, err = self.changes(ctx, record, before); err != nil {
			return nil, err
		}
	}
	review.Digest = goAppDigest(record.Key, record.File.Sha256, review)
	return review, nil
}

// What changed in the source between two files, by path.
func (self *GoApps) changes(ctx context.Context, record *goAppRecord, before *GoAppFile) ([]*GoAppChange, error) {
	older, newer := map[string]*GoAppSourceFile{}, map[string]*GoAppSourceFile{}
	names := []string{}
	for _, file := range before.Source {
		older[file.Path] = file
		names = append(names, file.Path)
	}
	for _, file := range record.File.Source {
		newer[file.Path] = file
		names = append(names, file.Path)
	}
	slices.Sort(names)
	repo := self.network().evsRepo(record.RepoId)
	if repo == nil {
		return nil, ErrGoAppUnavailable
	}
	changes := []*GoAppChange{}
	for _, name := range slices.Compact(names) {
		change := &GoAppChange{Path: name, Kind: GoAppChangeChanged}
		switch {
		case older[name] == nil:
			change.Kind = GoAppChangeAdded
		case newer[name] == nil:
			change.Kind = GoAppChangeRemoved
		case older[name].Sha256 == newer[name].Sha256:
			continue
		}
		change.Before = self.sourceText(ctx, repo, record, older[name])
		change.After = self.sourceText(ctx, repo, record, newer[name])
		changes = append(changes, change)
	}
	return changes, nil
}

// One version of a source file as text, empty where there is none to show. It is held to the hash that the build read.
func (self *GoApps) sourceText(ctx context.Context, repo goAppEvsRepo, record *goAppRecord, file *GoAppSourceFile) string {
	if file == nil {
		return ""
	}
	args := &EvsReadArgs{Path: strings.Trim(record.Folder+"/"+file.Path, "/"), NoWait: true, MaxByteCount: goAppReviewFileByteCount}
	version, ok := parseGoAppVersion(file.Version)
	if !ok {
		return ""
	}
	args.Version = version
	content := &harnessLimitedBuffer{limit: goAppReviewFileByteCount}
	if _, err := repo.ReadVersion(ctx, args, content); err != nil {
		return ""
	}
	text := content.buffer.Bytes()
	if goAppSha256(text) != file.Sha256 || bytes.IndexByte(text, 0) >= 0 {
		return ""
	}
	return strings.ToValidUTF8(string(text), "�")
}

// Runs the Go app's last file here, as the review with this digest showed it, keeping the permissions of these keys
// that the file before had. The person's own yes: nothing is allowed by it but what they keep. In a browser an address kept
// for another file takes their presence key, as one that is allowed anew does.
func (self *GoApps) Run(ctx context.Context, key string, digest string, permissionKeys []string) error {
	if err := goAppPersonCalls(ctx); err != nil {
		return err
	}
	if self.theHost().Engine == nil {
		return ErrGoAppNoEngine
	}
	record, err := self.record(ctx, key)
	if err != nil {
		return err
	}
	review, err := self.review(ctx, record)
	if err != nil {
		return err
	}
	if review.Digest != digest {
		return goAppRefusal(GoAppRefusedChanged, "the file or its source changed since it was shown", nil)
	}
	kept, err := review.keptPermissions(permissionKeys)
	if err != nil {
		return err
	}
	if !review.Seen || 0 < len(kept) {
		if err := self.acceptFile(ctx, key, record.File, kept, self.confirmPublish(key, record.Name, record.File.Sha256, kept)); err != nil {
			return err
		}
	}
	if record.Ran == nil || record.Ran.Sha256 != record.File.Sha256 {
		file := record.File
		if record, err = self.changeRecord(ctx, key, func(record *goAppRecord) error {
			record.Ran = file
			// a device that keeps the Go app running goes on with the file it has: this yes was for here
			return nil
		}); err != nil {
			return err
		}
		if record.File == nil || record.File.Sha256 != file.Sha256 {
			return goAppRefusal(GoAppRefusedChanged, "another file was built meanwhile", nil)
		}
	}
	_, err = self.start(ctx, record, record.File, nil, nil)
	return err
}

// Of the permissions that the file before had, those the person keeps.
func (self *GoAppReview) keptPermissions(permissionKeys []string) ([]*GoAppPermission, error) {
	kept := []*GoAppPermission{}
	for _, permissionKey := range permissionKeys {
		held := (&GoAppGrants{Permissions: self.Permissions}).permission(permissionKey)
		if held == nil {
			return nil, goAppRefusal(GoAppRefusedChanged, "a permission to keep isn't there any more", nil)
		}
		kept = append(kept, held)
	}
	return kept, nil
}

// Notes that the person has seen a file and lets it run, with what they keep of what the file before was allowed.
func (self *GoApps) acceptFile(ctx context.Context, key string, file *GoAppFile, kept []*GoAppPermission, confirm func(ctx context.Context) error) error {
	_, err := self.changeGrants(ctx, key, file.Sha256, func(grants *GoAppGrants) error {
		if err := confirm(ctx); err != nil {
			return err
		}
		grants.Seen = true
		for _, permission := range kept {
			grants.put(permission)
		}
		return nil
	})
	return err
}
