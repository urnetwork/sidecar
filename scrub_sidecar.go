//go:build !ios_extension && !sidecar_http

// A Sidecar's redaction list (DESIGN-COMPUTE §37.6; D-SCRUB-2): one a network, kept in this device's sealed store
// under redaction/ (NewRedactionListLocalStore), attached to the spool's redactor so every seal goes by it, and read
// by the Harness's live check before every model call (scrub_live.go). It applies only where this sidecar is the
// person's own: a tagged sidecar, which holds no person's key, redacts every match, as §16.7 had it (§37.5's tagged
// row), and a sidecar whose config state is not known yet reads as the person's, as listenersSidecarTagged does.

package sidecar

import (
	"context"
	"errors"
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
		self.records.spool.Redactor().SetList(self.records.redactions, self.RedactionsPersonal)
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

// Whether this sidecar is the person's own, so their list applies: false only where its standing config tags it.
func (self *Sidecar) RedactionsPersonal() bool {
	return !listenersSidecarTagged(self)
}

// The list where it applies to this sidecar now, else nil: what the Harness's live check reads at each call.
func (self *Sidecar) activeRedactions() *RedactionList {
	if !self.RedactionsPersonal() {
		return nil
	}
	list, err := self.Redactions()
	if err != nil {
		return nil
	}
	return list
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
	preview.PlacesCounted = preview.PlacesCounted && readErr == nil
	preview.scanFileNames(readCtx, value, list.Settings(), harnessFindRepos(readCtx, &harnessSidecarNetwork{sidecar: self}, self.clock))
	if len(preview.fileNames) != 0 {
		current := record.writer.auth()
		config, ok := current.(*configRecordAuth)
		if ok {
			repos := map[Id]protocol.RepoKind{}
			for id := range preview.fileNames {
				repo := config.state.Repo(id)
				if repo.GetKind() == protocol.RepoKind_REPO_KIND_GENERAL && current.Reads(id, record.writer.sidecarId) {
					repos[id] = repo.GetKind()
				}
			}
			remotes := self.EvsRepoRemotes(nil, repos)
			preview.fileWarnings(value, list, remotes, func(repo Id) bool { return record.writer.auth().Reads(repo, record.writer.sidecarId) })
		}
	}
	if !record.writer.auth().Reads(route.logId, record.writer.sidecarId) {
		return nil, ErrRecordNotReader
	}
	return preview, nil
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
	}
	return decided, nil
}
