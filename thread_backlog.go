//go:build !ios_extension && !sidecar_http

// The first scan of an added folder can find many old branches (§36.14). Persist only an opaque
// fingerprint per finding in the holder's sealed settings. A subsequent change exits the group.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const threadBacklogsFile = "thread-backlogs.json"

// A folder's presence, even with no old work, means that its first scan completed.
type threadBacklogs map[string]map[string]bool

// A moved tip, changed files or different source folder never inherit an older bulk decision.
func threadBacklogKey(t *Thread) string {
	data, _ := json.Marshal([]any{t.Key(), t.What, t.Where.Oid, t.Where.Fingerprint})
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

// Only old folder discoveries awaiting this person can take part. A waiting remote removal and
// a thread with a prior conflicting decision remain separate.
func (self threadBacklogs) group(v *ThreadVersion) string {
	t := v.Thread
	if v.Forked || t.Source.Kind != ThreadSourceFolder || t.State != ThreadStateOpen || t.WaitsOn != ThreadWaitsOnPerson || t.Unverified ||
		t.Source.Folder == "" || !self[t.Source.Folder][threadBacklogKey(t)] {
		return ""
	}
	return t.Source.Folder
}

// A partial file must not confer eligibility for a group operation.
func readThreadBacklogs(local threadFoldersLocal) (threadBacklogs, error) {
	rows := threadBacklogs{}
	if local == nil {
		return rows, nil
	}
	store, err := local.threadFoldersStore()
	if err != nil {
		return nil, err
	}
	file, err := store.Open(threadBacklogsFile)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return rows, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	content, err := io.ReadAll(file)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(content, &rows); err != nil || rows == nil {
		return nil, ErrThreadInvalid
	}
	return rows, nil
}

// Commit one completed scan. A partial scan is retried and never presented as a complete inventory.
func (self threadBacklogs) save(local threadFoldersLocal) error {
	if local == nil {
		return nil
	}
	store, err := local.threadFoldersStore()
	if err != nil {
		return err
	}
	file, err := store.Create(threadBacklogsFile)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := json.NewEncoder(file).Encode(self); err != nil {
		return err
	}
	return file.Commit()
}

// An existing thread, unknown age or new work stays in its normal group. Commit times classify
// presentation only. They grant no authority even when supplied by a malicious repository.
func (self *ThreadScanResult) backlog(now time.Time, counted map[string]bool, old map[string]bool) {
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).Unix()
	for _, t := range self.Findings {
		if counted[t.Key()] || t.Where.Oid == nil || t.Where.Worktree != "" || t.Unverified {
			continue
		}
		switch t.What {
		case ThreadWhatUnmerged, ThreadWhatUnpushed, ThreadWhatStash:
			if at := self.commitTimes[*t.Where.Oid]; at > 0 && at < today {
				old[threadBacklogKey(t)] = true
			}
		}
	}
}

// Build one preview over current signed revisions. The person sees every loss before confirming.
// A remote wait is never a substitute for a known archive in a group operation.
func (self *Harness) previewThreadBacklog(ctx context.Context, d *threadDecision, choice *ThreadChoice, versions []*ThreadVersion) error {
	host := &self.threads.work
	if host.drops == nil {
		return ErrThreadVaultUnavailable
	}
	groups, err := readThreadBacklogs(host.drops.local)
	if err != nil {
		return err
	}
	for _, v := range versions {
		if groups.group(v) != choice.Backlog {
			continue
		}
		member := &threadDecision{store: d.store, version: v, work: &threadWorkDecision{}}
		member.preview = ThreadPreview{Title: v.Thread.Title, Revision: threadReviewId(v.EntryId), Untrusted: v.Flagged}
		if err := host.previewDrop(ctx, member, choice); err != nil {
			return err
		}
		if member.work.drop == nil {
			return ErrThreadNeedsOwner
		}
		d.preview.Untrusted = d.preview.Untrusted || v.Flagged
		d.preview.Members = append(d.preview.Members, member.preview)
		d.preview.Lines = append(d.preview.Lines, member.preview.Title)
		d.preview.Lines = append(d.preview.Lines, member.preview.Lines...)
		d.batch = append(d.batch, member)
	}
	if len(d.batch) == 0 {
		return ErrThreadNotFound
	}
	d.preview.Title = fmt.Sprintf("Archive and drop %d items found from before today in %s", len(d.batch), choice.Backlog)
	return nil
}

// No removal begins until every archive is committed and read back. Each operation then revalidates its
// own exact version and local inventory. A changed target or interrupted operation stops the group.
func (self *threadDrops) applyBatch(ctx context.Context, members []*threadDecision) error {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	defer func() {
		select {
		case self.wake <- struct{}{}:
		default:
		}
	}()
	for _, member := range members {
		if err := self.seal(ctx, member.work.drop); err != nil {
			return err
		}
	}
	for _, member := range members {
		if err := self.commitDrop(ctx, member, false); err != nil {
			return err
		}
	}
	return nil
}
