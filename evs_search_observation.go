//go:build !ios_extension

// Names shown by an effective head read stay with its bounded, sealed per-path read record.
// An older store has no observations until the corresponding files are verified again.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"reflect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A file that a head read showed.
type evsSearchRead struct {
	args *EvsReadArgs
	info *EvsFileInfo
}

// Keeps the names of reads, all in one change of the store. A search observation can only augment a read record at the
// very same verified head and effective version. A concurrent read, removal, eviction or reseed therefore cannot
// revive an older name.
func (self *EvsPinStore) observeSearchFiles(repo Id, reads []*evsSearchRead, auth *bridge.AuthPin) error {
	if !self.bound.Load() || len(auth.GetChain()) != sha256.Size {
		return nil
	}
	return self.change(func(change *evsPinChange) error {
		for _, read := range reads {
			change.observeSearchFile(repo, read.args, read.info, auth)
		}
		return nil
	})
}

// One read's part of observeSearchFiles.
func (self *evsPinChange) observeSearchFile(repo Id, args *EvsReadArgs, info *EvsFileInfo, auth *bridge.AuthPin) {
	if args.Version != 0 || info.Version == 0 || info.HeadVersion == 0 {
		return
	}
	pin := self.pin(repo, info.RefId)
	record := self.read(repo, evsReadKey{refId: info.RefId, path: args.Path})
	if pin == nil || pin.Version != info.HeadVersion || record == nil || record.PinVersion != pin.Version || record.PinChain == nil || *record.PinChain != pin.Chain {
		return
	}
	if effective := record.Accepted; effective != nil {
		if effective.Absent || effective.Version != info.Version || effective.PushId != info.PushId {
			return
		}
	} else if record.EntryVersion != info.Version || record.CommitVersion != info.CommitVersion {
		return
	}
	refName := ""
	if args.RefId == nil {
		name := args.RefName
		if name == nil {
			name = EvsMainRefName
		}
		refName = string(name)
	} else if old := record.search; old != nil {
		refName = old.RefName
	}
	search := &evsSearchObservation{RefName: refName, Version: info.Version, Commit: info.CommitVersion, Push: info.PushId, Signer: info.SignerSidecarId, TimeMs: info.Time.UnixMilli(),
		Head: pin.Version, Chain: pin.Chain, AuthChain: bytes.Clone(auth.Chain), Tainted: info.Provenance == nil || info.Provenance.Tainted, Outside: info.Provenance != nil && info.Provenance.Imported}
	if record.search != nil && record.search.says(search) {
		return
	}
	observed := *record
	observed.search = search
	self.setRead(repo, &observed)
}

// Whether two observations are of the same version under the same head and policy, with the same marks.
func (self *evsSearchObservation) says(other *evsSearchObservation) bool {
	left, right := *self, *other
	sameChain := bytes.Equal(left.AuthChain, right.AuthChain)
	left.AuthChain, right.AuthChain = nil, nil
	return sameChain && reflect.DeepEqual(left, right)
}

// A current effective read may retain a name from a general repo only while the same verified policy still stands.
func (self *EvsRepo) searchReadObserver(args *EvsReadArgs) func(*EvsFileInfo) {
	if args.Version != 0 {
		return nil
	}
	observe := self.searchReadsObserver()
	if observe == nil {
		return nil
	}
	return func(info *EvsFileInfo) { observe([]*evsSearchRead{{args: args, info: info}}) }
}

// searchReadObserver of several head reads at once.
func (self *EvsRepo) searchReadsObserver() func(reads []*evsSearchRead) {
	if !self.client.searchNames.Load() {
		return nil
	}
	state, err := self.client.verifier.config()
	if err != nil || state == nil {
		return nil
	}
	row := state.Repo(self.repoId)
	if row.GetKind() != protocol.RepoKind_REPO_KIND_GENERAL || row.GetInbox() != protocol.RepoInbox_REPO_INBOX_NONE {
		return nil
	}
	auth := state.Pin()
	if auth == nil {
		return nil
	}
	return func(reads []*evsSearchRead) {
		current, err := self.client.verifier.config()
		if err != nil || current == nil || !bytes.Equal(auth.GetChain(), current.Pin().GetChain()) {
			return
		}
		if err := self.client.pins.observeSearchFiles(self.repoId, reads, auth); err != nil {
			self.client.log.Warningf("[evs] could not retain a verified name for search")
		}
	}
}

// A read's writer and, where an indexer said the file holds a search's words, what to call once the read has shown it
// (search_remote_opened.go). A sink that admits a read before its body, a search's own, opens no hit.
func (self *EvsRepo) searchOpenedReader(refId Id, args *EvsReadArgs, out io.Writer) (io.Writer, func(*EvsFileInfo)) {
	check := self.client.openedCheck.Load()
	if check == nil || out == nil {
		return out, nil
	}
	if _, early := out.(interface {
		admitEvsContent(context.Context, *EvsFileInfo) error
	}); early {
		return out, nil
	}
	maxByteCount, wanted := check.wants(self.repoId, refId, args.Path)
	if !wanted {
		return out, nil
	}
	copied := &evsOpenedCopy{out: out, maxByteCount: maxByteCount}
	return copied, func(info *EvsFileInfo) {
		if !copied.over {
			check.opened(info, self.repoId, args.Version != 0, copied.content.Bytes())
		}
	}
}

// Writes through to out and keeps a copy of at most maxByteCount bytes. A longer file keeps none.
type evsOpenedCopy struct {
	out          io.Writer
	maxByteCount int
	content      bytes.Buffer
	over         bool
}

// Passes p on, and keeps a copy of what was written until that would exceed maxByteCount, when it drops the copy.
func (self *evsOpenedCopy) Write(p []byte) (int, error) {
	n, err := self.out.Write(p)
	switch {
	case self.over:
	case self.maxByteCount-self.content.Len() < n:
		self.over = true
		self.content = bytes.Buffer{}
	default:
		self.content.Write(p[:n])
	}
	return n, err
}
