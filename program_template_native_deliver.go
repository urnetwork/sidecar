//go:build !ios_extension && !sidecar_http

// What a delivery needs of the checkout's repository (DESIGN-COMPUTE §41.12, §41.29): one object by its id, and one
// branch of the template's own moved to a commit the Harness built. The guest judges nothing it carries. A pack holds
// whole objects alone, each hashed as it is taken in, and evs applies the branch as it does any member's push, marked
// tainted.
package sidecar

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"io"
)

var _ ProgramTemplateRepositoryGuest = (*programTemplateNativeInstall)(nil)
var _ ProgramTemplateRepositoryGuest = (*programTemplateNativeRun)(nil)

// One object of the checkout's repository.
func (self *programTemplateNativeGuest) TemplateObject(ctx context.Context, checkout ProgramTemplateCheckout, oid string) (string, []byte, error) {
	if self.closed || self.sandbox == nil || checkout != self.checkout {
		return "", nil, ErrProgramStandingNotCovered
	}
	return self.native.repositories.object(ctx, self.place, oid)
}

// Keeps the Harness's commit on the template's branch: in the member's own repository, or for one on a git host sealed on
// this runner, since nothing reaches the host before the person's answer.
func (self *programTemplateNativeGuest) KeepTemplateBranch(ctx context.Context, checkout ProgramTemplateCheckout, branch *ProgramTemplateBranch) error {
	if self.closed || self.sandbox == nil || checkout != self.checkout || branch == nil || !templateBranchOf(checkout.Template, branch.Name) {
		return ErrProgramStandingNotCovered
	}
	return self.native.repositories.keep(ctx, self.place, branch)
}

// Moves the branch from Old to Head, whose new objects the pack holds. A branch already at Head is a repeat and stays.
func (self *programTemplateRepositories) keep(ctx context.Context, place programTemplatePlace, branch *ProgramTemplateBranch) error {
	head, err := evsGitOidDecodeHex([]byte(branch.Head))
	if err != nil || !templateOwnBranch(branch.Name) {
		return ErrProgramInvalid
	}
	repository, release, err := self.open(ctx, place)
	if err != nil {
		return err
	}
	defer release()
	if place.host != nil {
		return repository.keepHosted(ctx, branch, head)
	}
	tip, err := repository.fetch(ctx, branch.Name)
	if err != nil {
		return err
	}
	stands := ""
	if tip != nil {
		stands = tip.String()
	}
	if stands == branch.Head {
		return nil
	}
	if stands != branch.Old {
		return templatePassing(nil, "The branch %s moved while the run was working.", branch.Name)
	}
	if err := templateReadPack(branch.Pack, self.settings.templateDelivery(), func(kind string, content []byte) error {
		_, err := repository.git.objects.WriteGitObject(kind, content)
		return err
	}); err != nil {
		return err
	}
	if _, err := repository.git.objects.ReadCommit(ctx, head); err != nil {
		return err
	}
	if tip != nil {
		held, err := repository.holds(ctx, head, *tip)
		if err != nil {
			return err
		}
		if !held {
			return templateRefusal(nil, "The branch %s only moves forward.", branch.Name)
		}
	}
	return repository.push(ctx, branch.Name, head)
}

// Hands each whole object of a version 2 pack to take, in the pack's order. A delta, a tag, a bad checksum, bytes past
// the bounds or after the last object refuse it.
func templateReadPack(pack []byte, settings *ProgramTemplateDeliverySettings, take func(kind string, content []byte) error) error {
	body := len(pack) - sha1.Size
	if body < 12 || settings.PackMaxByteCount < len(pack) || string(pack[:4]) != "PACK" || binary.BigEndian.Uint32(pack[4:8]) != 2 {
		return ErrEvsGitObjectInvalid
	}
	if sum := sha1.Sum(pack[:body]); !bytes.Equal(sum[:], pack[body:]) {
		return ErrEvsGitObjectInvalid
	}
	reader := bufio.NewReader(bytes.NewReader(pack[12:body]))
	for range binary.BigEndian.Uint32(pack[8:12]) {
		first, err := reader.ReadByte()
		if err != nil {
			return ErrEvsGitObjectInvalid
		}
		size, shift := int64(first&0x0f), 4
		for next := first; next&0x80 != 0; shift += 7 {
			if next, err = reader.ReadByte(); err != nil || 32 < shift {
				return ErrEvsGitObjectInvalid
			}
			size |= int64(next&0x7f) << shift
		}
		kind := map[byte]string{1: evsGitCommitKind, 2: evsGitTreeKind, 3: evsGitBlobKind}[first>>4&7]
		if kind == "" || int64(settings.ObjectMaxByteCount) < size {
			return ErrEvsGitObjectInvalid
		}
		inflated, err := zlib.NewReader(reader)
		if err != nil {
			return ErrEvsGitObjectInvalid
		}
		content, err := io.ReadAll(io.LimitReader(inflated, size+1))
		if err != nil || int64(len(content)) != size {
			return ErrEvsGitObjectInvalid
		}
		if err := take(kind, content); err != nil {
			return err
		}
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		return ErrEvsGitObjectInvalid
	}
	return nil
}
