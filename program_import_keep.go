//go:build !ios_extension && !sidecar_http

// A Keep is one sealed receipt on this device. It carries no execution
// authority. The local check never sends an import name to a service.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"time"
)

// The device resolves this scope from the member's verified current program
// version and local approval keys. No API argument supplies this authority.
type ProgramImportNoticeScope struct {
	MemberId   Id
	DeviceId   Id
	EntryId    Id
	Store      SidecarStore
	CanApprove bool
}

// Resolve from local state only, even when a refresh of the public policy failed.
type ProgramImportNoticeHost interface {
	ProgramFeaturedPolicy
	ImportNoticeScope(ctx context.Context, installed *ProgramImportReference) (*ProgramImportNoticeScope, error)
}

// The person sees the exact signed warning and must name its reason to Keep.
type ProgramImportNotice struct {
	Withdrawal ProgramFeaturedDelisting `json:"withdrawal"`
	Commit     string                   `json:"commit"`
	// The warning's one line, as each surface shows it.
	Line string `json:"line"`
	// The commit a later release features in place of the pulled one, which Update opens. Empty offers no Update. It
	// is outside the digest, so a release that brings a fix never repeats a warning the person kept.
	Update string        `json:"update,omitempty"`
	Digest ProgramSha256 `json:"digest"`
	// What the warning waits for, in the person's words (Appendix K's K-127); the import runs on meanwhile.
	Waits string `json:"waits"`
}

// Bind the local receipt to this installation, its verified program version,
// the release identity and this warning. A change to any of them warns again.
func (self *ProgramImportNoticeScope) notice(ref *ProgramImportReference, warning *ProgramFeaturedDelisting) (*ProgramImportNotice, SidecarStore, error) {
	if self == nil || self.Store == nil || self.MemberId == (Id{}) || self.DeviceId == (Id{}) || self.EntryId == (Id{}) ||
		ref == nil || ref.Fields == nil || ref.Fields.Featured == nil || ref.Removed || ref.Enclave == "" || ref.Snapshot == "" ||
		warning == nil || ref.Name != ref.Fields.Featured.Name || featuredWithdrawal([]ProgramFeaturedDelisting{*warning}, ref.Name, ref.Fields.Commit) == nil {
		return nil, nil, ErrProgramImportChanged
	}
	identity, err := ref.reviewIdentity()
	if err != nil {
		return nil, nil, err
	}
	binding := struct {
		Member    Id                        `json:"member"`
		Device    Id                        `json:"device"`
		Version   Id                        `json:"version"`
		Reference ProgramSha256             `json:"reference"`
		Warning   *ProgramFeaturedDelisting `json:"warning"`
	}{Member: self.MemberId, Device: self.DeviceId, Version: self.EntryId, Reference: identity, Warning: warning}
	raw, err := programCanonicalJson(binding)
	if err != nil {
		return nil, nil, err
	}
	store, err := self.Store.Directory("program-featured-keep/"+self.MemberId.String(), "program-featured-keep")
	if err != nil {
		return nil, nil, err
	}
	waits := heldWaitOn(&HarnessWait{Row: "K-127", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsCall, On: "you to remove, update or keep it"}, time.Time{})
	return &ProgramImportNotice{Withdrawal: *warning, Commit: ref.Fields.Commit, Line: warning.Line(), Digest: sha256.Sum256(raw), Waits: waits}, store, nil
}

// Any damaged, partial or unavailable member store leaves the warning visible.
func (self *ProgramImportNotice) kept(store SidecarStore) (bool, error) {
	reader, err := store.Open(self.Digest.String())
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer reader.Close()
	var marker [sha256.Size + 1]byte
	count, err := io.ReadFull(reader, marker[:])
	if !errors.Is(err, io.ErrUnexpectedEOF) || count != sha256.Size || !bytes.Equal(marker[:count], self.Digest[:]) {
		return false, ErrSidecarStoreFailed
	}
	return true, nil
}

// Scope lookup and warning matching run again at Keep, independently of the display.
func (self *ProgramSettings) importNotice(ctx context.Context, name string) (*ProgramImportNotice, SidecarStore, bool, error) {
	if self == nil || name == "" {
		return nil, nil, false, ErrProgramImportUnavailable
	}
	entries, err := self.InstalledPacks(ctx, name)
	if err != nil {
		return nil, nil, false, err
	}
	ref := entries[0].Reference
	if ref.Fields == nil {
		return nil, nil, false, ErrProgramImportChanged
	}
	if ref.Fields.Featured == nil {
		return nil, nil, false, nil
	}
	host, ok := self.ImportHost.(ProgramImportNoticeHost)
	if !ok {
		return nil, nil, false, ErrProgramImportUnavailable
	}
	gate := host.FeaturedPolicyGate()
	if gate == nil || gate.store == nil {
		return nil, nil, false, ErrComputePolicyNotCurrent
	}
	warning, err := gate.store.featuredWarning(ref.Name, ref.Fields.Commit)
	if err != nil || warning == nil {
		return nil, nil, false, err
	}
	scope, err := host.ImportNoticeScope(ctx, ref)
	if err != nil {
		return nil, nil, false, err
	}
	notice, store, err := scope.notice(ref, warning)
	if err != nil {
		return nil, nil, false, err
	}
	// The warning stands without a fix. A release or a policy this device can't verify now offers none.
	if fixed, err := currentFeaturedReview(self.ImportHost, ref.Name); err == nil && fixed.Pin.Commit != ref.Fields.Commit {
		notice.Update = fixed.Pin.Commit
	}
	return notice, store, scope.CanApprove, nil
}

// Keep the previous display on a read error. Never gate a run on this read.
func (self *ProgramSettings) PackWarning(ctx context.Context, name string) (*ProgramImportNotice, error) {
	notice, store, _, err := self.importNotice(ctx, name)
	if err != nil || notice == nil {
		return nil, err
	}
	kept, err := notice.kept(store)
	if err != nil {
		return notice, err
	}
	if kept {
		return nil, nil
	}
	return notice, nil
}

// Only a confirmed person on an approval-capable device may acknowledge
// this exact reason. An earlier acknowledged pin never covers a new one.
func (self *ProgramSettings) KeepPack(ctx context.Context, name, reason string, reviewed ProgramSha256, confirmed bool) error {
	if !confirmed {
		return ErrProgramConfirmationRequired
	}
	notice, store, canApprove, err := self.importNotice(ctx, name)
	if err != nil {
		return err
	}
	if !canApprove || notice == nil || notice.Withdrawal.Reason != reason || notice.Digest != reviewed {
		return ErrProgramImportChanged
	}
	writer, err := store.Create(reviewed.String())
	if err != nil {
		return err
	}
	defer writer.Close()
	count, err := writer.Write(reviewed[:])
	if err != nil {
		return err
	}
	if count != len(reviewed) {
		return io.ErrShortWrite
	}
	return writer.Commit()
}
