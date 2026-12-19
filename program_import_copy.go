//go:build !ios_extension && !sidecar_http

// Change on T55 and T57 reviews a separate link import. The original name,
// featured installer, setup approval and running state stay with the original.
package sidecar

import (
	"context"
	"maps"
	"slices"
)

// An installed source has to be the exact current approver-written entry.
// A preview without an installation is eligible only as a verified featured pin.
func (self *ProgramSettings) packCopyEntry(ctx context.Context, ref *ProgramImportReference) (Id, error) {
	if ref == nil || ref.Fields == nil || ref.Removed || ref.Task != "build" {
		return Id{}, ErrProgramImportChanged
	}
	if ref.Enclave == "" && ref.Snapshot == "" {
		if ref.Fields.Featured == nil || ref.Fields.UpdateOf != "" {
			return Id{}, ErrProgramImportChanged
		}
		return Id{}, nil
	}
	version, err := self.importVersion(ctx, ref)
	if err != nil || version == nil || version.EntryId == (Id{}) {
		return Id{}, ErrProgramImportChanged
	}
	return version.EntryId, nil
}

// Preserve the original review's narrow choices. A command, setup step,
// hook or connector must be selected again, even when enabled on the source.
// A release cannot give permission for another folder under a different name.
func packCopyItems(prior *ProgramPackReview, choices map[string]bool) (map[string]bool, error) {
	pending := maps.Clone(choices)
	result := make(map[string]bool, len(prior.Items))
	for _, item := range prior.Items {
		on := item.Kind == "skill" && item.Enabled
		if choice, ok := pending[item.Path]; ok {
			if choice && (item.Blocked || item.Kind == "skill" && !item.Enabled && prior.Reference.Fields.Featured != nil) {
				return nil, ErrProgramImportTree
			}
			on = choice
			delete(pending, item.Path)
		}
		result[item.Path] = on
	}
	if len(pending) != 0 {
		return nil, ErrProgramImportTree
	}
	return result, nil
}

// Reopen the verified pin before deriving a review. Nothing from the caller
// can redirect the source, select a newer ref or keep the release signature.
func (self *ProgramSettings) reviewPackCopy(ctx context.Context, request *ProgramPackRequest) (*ProgramPackReview, error) {
	prior := request.Copy.clone()
	options := request.Options
	if request.Ref != "" || request.Input == "" || request.Input != prior.Name || options.Name == "" || options.Name == prior.Name {
		return nil, ErrProgramImportChanged
	}
	if _, err := featuredNameReview(options.Name); err != nil {
		return nil, err
	}
	entry, err := self.packCopyEntry(ctx, prior)
	if err != nil {
		return nil, err
	}
	checkout, original, err := self.verifyImport(ctx, self.ImportHost, self.ImportHost, prior)
	if err != nil {
		return nil, err
	}
	source, err := parseImportSource(prior.Fields.Source)
	if err != nil {
		return nil, err
	}
	source.ref = prior.Fields.Ref
	options.Items, err = packCopyItems(original, options.Items)
	if err != nil {
		return nil, err
	}
	review, err := checkout.review(ctx, source, self.ImportHost, options)
	if err != nil {
		return nil, err
	}
	fields := review.Reference.Fields
	if fields.Featured != nil || fields.Commit != prior.Fields.Commit || !slices.Equal(fields.TreeSha256, prior.Fields.TreeSha256) ||
		fields.Source != prior.Fields.Source || fields.UpdateOf != "" {
		return nil, ErrProgramImportChanged
	}
	if latest, err := self.packCopyEntry(ctx, prior); err != nil || latest != entry {
		return nil, ErrProgramImportChanged
	}
	if prior.Fields.Featured != nil {
		if _, err := featuredImportReview(self.ImportHost, prior); err != nil {
			return nil, err
		}
	}
	review.Notices = append(review.Notices, "This copy is a separate link import. It has no Featured status or curated setup. Review its settings and approve a new enclave.")
	return review, nil
}
