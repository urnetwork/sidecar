//go:build !ios_extension && !sidecar_http

// A shared import is an untrusted pin. Only the recipient's personal
// service can read its public tree, check the choices and quote a new Get.
package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
)

// Recheck the member's authority before every external read and before
// publishing the result. A reference authorizes no import, trust or run.
func (self *ProgramImport) reviewReference(ctx context.Context, vault programVaultScope, archive *agentxArchive, underHarness func() bool) (*ProgramImportReview, error) {
	if archive.definition != nil || self.sources.packs == nil {
		return nil, ErrProgramImportUnavailable
	}
	current := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if underHarness != nil && underHarness() {
			return ErrProgramPersonAct
		}
		if self.sources.tagged() {
			return ErrProgramTaggedSidecar
		}
		if scope, err := self.sources.vault(); err != nil || scope != vault || scope.memberId == (Id{}) || scope.vaultId == (Id{}) {
			return ErrProgramVaultUnavailable
		}
		return nil
	}
	if err := current(); err != nil {
		return nil, err
	}
	settings, err := self.sources.packs()
	if err != nil {
		return nil, err
	}
	if settings == nil || settings.ImportHost == nil {
		return nil, ErrProgramImportUnavailable
	}
	if err := current(); err != nil {
		return nil, err
	}
	host := settings.ImportHost
	review, err := settings.ReviewSharedImport(ctx, host, host, archive.reference)
	if err != nil {
		return nil, err
	}
	if err := current(); err != nil {
		return nil, err
	}
	if err := review.quote(ctx, host); err != nil {
		return nil, err
	}
	if err := current(); err != nil {
		return nil, err
	}
	return &ProgramImportReview{
		ProgramPackReview: review, FileKind: ProgramKindImport, Name: review.Reference.Name,
		Sha256: hex.EncodeToString(archive.sourceSha256[:]),
	}, nil
}

// Keep the ordinary sheet intact. A pack preview has none of its graph,
// model choices, trust data, import expiry or schedule. An empty review id
// and explicit false trust make it unusable with the ordinary Import path.
func (self *ProgramImportReview) MarshalJSON() ([]byte, error) {
	type ordinarySheet ProgramImportReview
	if self == nil || self.ProgramPackReview == nil {
		return json.Marshal((*ordinarySheet)(self))
	}
	if self.FileKind != ProgramKindImport || self.Trusted || self.ReviewId != "" ||
		self.Reference == nil || self.Offer == nil || self.Name != self.Reference.Name {
		return nil, ErrProgramImportShared
	}
	return json.Marshal(&struct {
		*ProgramPackReview
		FileKind ProgramKind `json:"file_kind"`
		Name     string      `json:"name"`
		Sha256   string      `json:"sha256"`
		ReviewId string      `json:"review_id"`
		Trusted  bool        `json:"trusted"`
	}{
		ProgramPackReview: self.ProgramPackReview,
		FileKind:          self.FileKind,
		Name:              self.Name,
		Sha256:            self.Sha256,
	})
}
