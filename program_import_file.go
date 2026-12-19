//go:build !ios_extension && !sidecar_http

// One optional text comparison for a reviewed upstream change. A repository
// path is only a key into the two verified trees and never a local file name.
package sidecar

import (
	"bytes"
	"context"
	"unicode/utf8"
)

// Nil text is distinguished from an empty file by the listed digest and
// the binary flag. There is no truncation of either side of a text change.
type ProgramImportFilePreview struct {
	Path   string  `json:"path"`
	Before *string `json:"before,omitempty"`
	After  *string `json:"after,omitempty"`
	Binary bool    `json:"binary"`
}

// Preserve executable-bit-only changes. The parent lists both exact modes
// and hashes even for binary files, which are never opened by the viewer.
func (self *ProgramImportFilePreview) read(changes []ProgramImportFileChange, before, after importTree) error {
	for _, change := range changes {
		if change.Path != self.Path {
			continue
		}
		prior, had := before[change.Path]
		next, has := after[change.Path]
		if importFileDigest(prior, had) != change.Before || importFileDigest(next, has) != change.After {
			return ErrProgramImportChanged
		}
		for _, data := range [][]byte{prior.data, next.data} {
			if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
				self.Binary = true
				return nil
			}
		}
		if had {
			text := string(prior.data)
			self.Before = &text
		}
		if has {
			text := string(next.data)
			self.After = &text
		}
		return nil
	}
	return ErrProgramImportChanged
}

// A file tap must replay the digest of the exact review. No stale or
// unlisted path reaches an app, even when an upstream commit has moved.
func (self *ProgramSettings) PackChanges(ctx context.Context, request *ProgramPackChange) (*ProgramImportUpdate, error) {
	if request == nil || (request.Path == "") != (request.Reviewed == ProgramSha256{}) {
		return nil, ErrProgramImportChanged
	}
	if request.Path == "" {
		return self.ReviewPackUpdate(ctx, request.Input, request.Keep)
	}
	file := &ProgramImportFilePreview{Path: request.Path}
	review, err := self.packUpdate(ctx, request.Input, request.Keep, file)
	if err != nil {
		return nil, err
	}
	if review.Digest != request.Reviewed {
		return nil, ErrProgramImportChanged
	}
	review.File = file
	return review, nil
}
