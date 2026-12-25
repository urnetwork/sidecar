//go:build !ios_extension && !sidecar_http

// A Sidecar's redaction list (DESIGN-COMPUTE §37.6; D-SCRUB-2): one a network, kept in this device's sealed store
// under redaction/ (NewRedactionListLocalStore), attached to the spool's redactor so every seal goes by it, and read
// by the Harness's live check before every model call (scrub_live.go). It applies where this sidecar is the person's
// own, and on their agents' enclave, one of their devices (§11.4), which only follows it: it holds what the person's
// devices decided and decides nothing (RedactionList.follow). Every other tagged sidecar holds no person's key and
// redacts every match, as §16.7 had it (§37.5's tagged row), and a sidecar whose config state is not known yet reads as
// the person's, as listenersSidecarTagged does.

package sidecar

import (
	"context"
	"crypto/rand"
	"errors"
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/urnetwork/sidecar/protocol"
)

// The list's directory and its class in the sealed store. Format values.
const (
	redactionDirectoryName = "redaction"
	redactionStoreClass    = "redaction"
)

// This network's redaction list, made at first use. ErrSidecarStoreLocked before enrollment.
func (self *Sidecar) Redactions() (*RedactionList, error) {
	networkId := self.knownNetworkId()
	if self.instance == nil || networkId == nil {
		return nil, ErrSidecarStoreLocked
	}
	self.records.stateLock.Lock()
	defer self.records.stateLock.Unlock()
	self.records.forNetworkWithLock(*networkId)
	return self.redactionsWithLock()
}

// The list, made where there is none, and attached to the spool's redactor where a spool is.
func (self *Sidecar) redactionsWithLock() (*RedactionList, error) {
	if self.records.redactions == nil {
		if self.records.networkId == nil {
			return nil, ErrSidecarStoreLocked
		}
		networkId := *self.records.networkId
		settings := DefaultScrubSettings()
		if self.settings.Ingest != nil && self.settings.Ingest.Scrub != nil {
			settings = self.settings.Ingest.Scrub
		}
		list, err := NewRedactionList(&RedactionListArgs{
			Store: NewRedactionListLocalStore(func() (SidecarStore, error) {
				if current := self.knownNetworkId(); current == nil || *current != networkId {
					return nil, ErrSidecarStoreLocked
				}
				return (&sealedStore{instance: self.instance, networkId: &networkId}).Directory(redactionDirectoryName, redactionStoreClass)
			}),
			Settings: settings,
			Clock:    self.settings.ClockOrReal(),
		})
		if err != nil {
			return nil, err
		}
		list.askChanged = self.records.redactionWakeWithLock()
		self.records.redactions = list
	}
	if self.records.spool != nil {
		list := self.records.redactions
		self.records.spool.Redactor().SetList(list, func() bool { return self.redactionsApply(list) })
	}
	return self.records.redactions, nil
}

// Attaches the list to a spool Sidecar.Spool just made. A list that cannot be made leaves the spool's redactor
// redacting every match, failing closed.
func (self *Sidecar) attachRedactionsWithLock() {
	if _, err := self.redactionsWithLock(); err != nil && self.log != nil {
		self.log.Warningf("[redaction]the list is off, so every match is redacted: %v", err)
	}
}

// The list as the person reads it, with the names of its runs' agents (§37.7's card and again rows) and of the devices a
// redaction still waits for (§37.9).
func (self *Sidecar) RedactionsView() (*RedactionListView, error) {
	list, err := self.Redactions()
	if err != nil {
		return nil, err
	}
	view, err := list.List()
	if err != nil {
		return nil, err
	}
	// a state that does not read leaves them out: the list itself still stands
	view.Stores, _ = self.acceptedStores()
	// a name is a person's or a parent agent's words, so it may hold what the list keeps out of view, or what a terminal
	// acts on
	shown := func(name string) bool {
		if name == "" || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return false
		}
		clean, _, err := (scrubHistory{RedactionList: list}).projectHistory([]byte(name))
		return err == nil && string(clean) == name
	}
	if slices.ContainsFunc(slices.Collect(maps.Values(view.Progress)), func(progress *RedactionProgress) bool { return len(progress.WaitingFor) != 0 }) {
		// without a config read here yet, the start of its id says which device it is
		names, _ := self.computeConfigSidecarNames(context.Background())
		for _, progress := range view.Progress {
			for i := range progress.WaitingFor {
				if name := names[progress.WaitingFor[i].SidecarId]; shown(name) {
					progress.WaitingFor[i].Name = name
				}
			}
		}
	}
	runs, err := self.Runs()
	if err != nil {
		// the ids still say which run each is
		return view, nil
	}
	name := func(runId Id) {
		run, err := runs.Get(runId)
		if err != nil || run == nil || !shown(run.AgentName) {
			return
		}
		if view.RunNames == nil {
			view.RunNames = map[string]string{}
		}
		view.RunNames[runId.String()] = run.AgentName
	}
	for _, ask := range view.Asks {
		if ask.RunId != nil {
			name(*ask.RunId)
		}
	}
	for _, entry := range view.Entries {
		if entry.FirstSeenRunId != nil {
			name(*entry.FirstSeenRunId)
		}
		for _, runId := range entry.SeenAgainRunIds {
			name(runId)
		}
	}
	return view, nil
}

// Whether this sidecar is the person's own, where they read their list and decide: false only where its standing config
// tags it.
func (self *Sidecar) RedactionsPersonal() bool {
	return !listenersSidecarTagged(self)
}

// Whether this sidecar is a standing incarnation of its sponsor's agents' enclave, by its verified row: it follows their
// list. Every other tagged sidecar holds none.
func (self *Sidecar) redactionsFollowed() bool {
	state, sidecarId, ok := listenersSidecarState(self)
	if !ok {
		return false
	}
	row := state.SidecarRow(sidecarId)
	admission, ok := ConfigRowEnclaveAdmission(row)
	return ok && admission.Agents && row.GetRevokedAt() == 0
}

// Whether list applies to this sidecar now, told whether it only follows the person's devices here.
func (self *Sidecar) redactionsApply(list *RedactionList) bool {
	followed := self.redactionsFollowed()
	if !followed && !self.RedactionsPersonal() {
		return false
	}
	list.follow(followed)
	return true
}

// The list where it applies to this sidecar now, nil where none does. An error is a list that applies and is not there.
func (self *Sidecar) appliedRedactions() (*RedactionList, error) {
	if !self.RedactionsPersonal() && !self.redactionsFollowed() {
		return nil, nil
	}
	list, err := self.Redactions()
	if err != nil || !self.redactionsApply(list) {
		return nil, err
	}
	return list, nil
}

// The list where it applies to this sidecar now, else nil: what the Harness's live check reads at each call.
func (self *Sidecar) activeRedactions() *RedactionList {
	list, err := self.appliedRedactions()
	if err != nil {
		return nil
	}
	return list
}

// The secrets a write to a repo other people read is refused for (DESIGN §16.7, DESIGN-COMPUTE §37.21's shared row):
// every match the person has not kept, and each value of their list no rule would find. It fails closed: a list that is
// not there to ask, or that does not read, is an error, never a match, for a match is what a person may send anyway.
func (self *Sidecar) ScanSharedWrite(text []byte) ([]RedactMatch, error) {
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		return nil, err
	}
	list, err := self.appliedRedactions()
	if err != nil {
		return nil, err
	}
	if list != nil {
		redactor.SetList(list, func() bool { return self.redactionsApply(list) })
	}
	matches := redactor.Scan(text)
	if slices.ContainsFunc(matches, func(match RedactMatch) bool { return match.Rule == scrubListUnavailableRule }) {
		return nil, ErrRedactionListUnavailable
	}
	return matches, nil
}

// Has this device's list take what the person decided on their other devices, for what waited here while this one may have
// been offline: their vault is read again where that was not done a moment ago. It waits HistorySyncTimeout at most and
// answers whether it did: a vault that cannot be read now leaves the list as this device has it, and so does one with a
// decision under a key that this device has yet to get.
func (self *Sidecar) supportTakeDecisions(ctx context.Context) bool {
	record, err := self.Record()
	if err != nil {
		return false
	}
	share, ok := record.sharing.(*scrubShare)
	list := self.activeRedactions()
	if !ok || list == nil {
		return false
	}
	settings := list.Settings()
	waitCtx, cancel := context.WithTimeout(ctx, settings.HistorySyncTimeout)
	defer cancel()
	return share.awaitTaken(waitCtx, list, settings.ShareRetryTimeout)
}

// Counts the bodies this device may read: what the vault took since its last
// sync is read first, then the session bodies filed apart, which it fetches,
// scans and drops (§24.5, §37.10, §37.12). All that reading has one bounded
// wait. A vault that does not answer in time leaves the bodies held already,
// and a count that says it is not complete. The list alone remains usable
// before a vault has been bound or unlocked.
func (self *Sidecar) PreviewRedaction(ctx context.Context, value []byte) (*RedactionPreview, error) {
	if !self.RedactionsPersonal() {
		return nil, ErrRedactionsTagged
	}
	list, err := self.Redactions()
	if err != nil {
		return nil, err
	}
	preview, err := list.Preview(value)
	if err != nil {
		return nil, err
	}
	record, err := self.Record()
	if err != nil {
		return preview, ctx.Err()
	}
	auth := record.writer.auth()
	route, err := recordVaultRoute(auth, record.writer.sidecarId)
	if err != nil || !auth.Reads(route.logId, record.writer.sidecarId) {
		return preview, ctx.Err()
	}
	readCtx, cancel := context.WithTimeout(ctx, list.Settings().HistorySyncTimeout)
	defer cancel()
	readErr := record.readNewest(readCtx, route.logId)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	err = preview.scanHistory(ctx, value, list.Settings(), func(ctx context.Context, from int, limit int) ([]*RecordReadEntry, int, error) {
		return record.reader.EntriesPage(ctx, route.logId, from, limit)
	}, func(visit func(*RecordReadEntry) error) error {
		return record.reader.visitDeferredBodies(readCtx, route.logId, visit)
	})
	if err != nil {
		return nil, err
	}
	var memoryErr error
	if self.EvsClient() != nil {
		preview.MemoryCount, memoryErr = newScrubMemory(self).count(readCtx, value, list.Settings())
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	preview.PlacesCounted = preview.PlacesCounted && readErr == nil && memoryErr == nil
	preview.scanFileNames(readCtx, value, list.Settings(), harnessFindRepos(readCtx, &harnessSidecarNetwork{sidecar: self}, self.clock))
	if len(preview.fileNames) != 0 {
		readable := func(id Id) bool { return scrubReadsFiles(record.writer.auth(), id, record.writer.sidecarId) }
		repos := map[Id]protocol.RepoKind{}
		for id := range preview.fileNames {
			if readable(id) {
				repos[id] = protocol.RepoKind_REPO_KIND_GENERAL
			}
		}
		preview.fileWarnings(value, list, self.EvsRepoRemotes(nil, repos), readable)
	}
	if !record.writer.auth().Reads(route.logId, record.writer.sidecarId) {
		return nil, ErrRecordNotReader
	}
	preview.NeverLeft = preview.NeverLeft && preview.PlacesCounted
	return preview, nil
}

// Whether sidecarId reads the files of the general repo id now. The view's own Reads answers for record logs alone.
func scrubReadsFiles(auth RecordAuthView, id Id, sidecarId Id) bool {
	config, ok := auth.(*configRecordAuth)
	return ok && config.state.Repo(id).GetKind() == protocol.RepoKind_REPO_KIND_GENERAL &&
		config.acl.EvsAccess(AclSidecarSubject(sidecarId), id, AclTokenAudienceEvs, config.at).Rights.Has(AclEvsRead)
}

// Adds the repos where a file's own name holds value, which no history need
// have linked (DESIGN-COMPUTE §39.18). It reads the names this person may read
// and no file. A repo whose names do not answer in ctx's time is left out, as
// its history is, and the next preview asks it again.
func (self *RedactionPreview) scanFileNames(ctx context.Context, value []byte, settings *ScrubSettings, repos []*FileFindRepo) {
	temporary, err := NewRedactionList(&RedactionListArgs{Settings: settings})
	if err != nil {
		return
	}
	if _, err := temporary.Redact(value); err != nil {
		return
	}
	projection := scrubHistory{RedactionList: temporary, preview: true}
	for _, repo := range repos {
		names, err := repo.Names(ctx, nil, repo.Remote.RefMode == "git")
		if err != nil {
			continue
		}
		if slices.ContainsFunc(names.Files, func(file *FileName) bool {
			// the rules of a short value, which stands alone, are the list's to apply
			return strings.Contains(file.Path, string(value)) && indexNameAllowed(file.Path) && repo.Allow(file.Path) && projection.historyName(file.Path) != file.Path
		}) {
			self.fileNames[names.RepoId] = true
		}
	}
}

// Sends what this device's writer still holds, then reads what logId has past
// the reader's last sync. An entry that could not be sent does not keep the
// others from being read. An error leaves the reader what it verified.
func (self *SidecarRecord) readNewest(ctx context.Context, logId Id) error {
	sendErr := self.Flush(ctx)
	return errors.Join(sendErr, self.reader.Sync(ctx, logId))
}

// The label comes from the owner's installed network, never from an
// untrusted file path. Withhold even that when it includes a protected value.
func (self *RedactionPreview) fileWarnings(value []byte, list *RedactionList, remotes map[Id]EvsRepoRemote, readable func(Id) bool) {
	temporary, err := NewRedactionList(&RedactionListArgs{Settings: list.Settings()})
	if err != nil {
		return
	}
	if _, err := temporary.Redact(value); err != nil {
		return
	}
	current := scrubHistory{RedactionList: list}
	selected := scrubHistory{RedactionList: temporary, preview: true}
	for repo := range self.fileNames {
		remote := remotes[repo].Url
		parsed, err := ParseGitRemoteUrl(remote)
		if err != nil || parsed.RepoId != repo || parsed.String() != remote || strings.IndexFunc(remote, unicode.IsControl) >= 0 ||
			selected.historyName(remote) != remote || current.historyName(remote) != remote || !readable(repo) {
			continue
		}
		self.FileRepositories = append(self.FileRepositories, remote)
	}
	slices.Sort(self.FileRepositories)
}

// The person's answers (RedactionList.Decide), and for the ones that redact, each file an attached harness keeps itself
// that holds a value (§37.13). A search that fails or runs out of time never undoes an answer.
func (self *Sidecar) DecideRedactions(ctx context.Context, decisions []*RedactionDecision) (*RedactionDecided, error) {
	if !self.RedactionsPersonal() {
		return nil, ErrRedactionsTagged
	}
	list, err := self.Redactions()
	if err != nil {
		return nil, err
	}
	decided, err := list.Decide(decisions)
	if err != nil {
		return nil, err
	}
	redacted := []string{}
	for i, decision := range decisions {
		if decision.Answer == RedactionAnswerRedact {
			redacted = append(redacted, decided.EntryIds[i])
		}
	}
	decided.Stores = self.decidedStores(ctx, redacted)
	return decided, nil
}

// Apply the owner's confirmed value even when some history is unavailable.
// A later local preview can add warnings but cannot roll back that decision.
func (self *Sidecar) RedactValue(ctx context.Context, value []byte) (*RedactionDecided, error) {
	if !self.RedactionsPersonal() {
		return nil, ErrRedactionsTagged
	}
	list, err := self.Redactions()
	if err != nil {
		return nil, err
	}
	decided, err := list.Redact(value)
	if err != nil {
		return nil, err
	}
	if preview, err := self.PreviewRedaction(ctx, value); err == nil && self.historyList() == list {
		decided.FileRepositories = preview.FileRepositories
		decided.Caveats = preview.Caveats
		decided.Exports = preview.Exports
		decided.NeverLeft = preview.NeverLeft
	}
	decided.Stores = self.decidedStores(ctx, decided.EntryIds)
	return decided, nil
}

// Text an app drew earlier as it may draw it now, each value the person's list redacts as its marker (§37.11): what an
// app asks for the text it holds when a redaction event reaches it. Nothing of text is kept.
func (self *Sidecar) RedactedDisplay(text []byte) (*RedactionDisplay, error) {
	if !self.RedactionsPersonal() {
		return nil, ErrRedactionsTagged
	}
	list, err := self.Redactions()
	if err != nil {
		return nil, err
	}
	masked, err := list.RedactedDisplay(text)
	if err != nil {
		return nil, err
	}
	if masked == nil {
		masked = text
	}
	return &RedactionDisplay{Text: string(masked)}, nil
}
