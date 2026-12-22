//go:build !ios_extension && !sidecar_http

// Verify the per-folder evidence independently of the archive digest. A
// featured entry can enable only the folders whose exact bytes and licences
// were reviewed in the installed release.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// A reference always binds the whole release entry, including setup and the
// release's review, even if the upstream commit has not changed.
func (self *featuredReview) reference() (*protocol.FeaturedRef, error) {
	if self == nil || !self.valid() {
		return nil, errFeaturedInvalid
	}
	encoded, err := programCanonicalJson(self)
	if err != nil {
		return nil, errFeaturedInvalid
	}
	digest := sha256.Sum256(encoded)
	return &protocol.FeaturedRef{Name: self.Pin.Name, Release: self.Release, Sha256: digest[:]}, nil
}

// Hash the tree as Git does, preserving executable bits and the exact names.
// No checkout or shell is involved. The import reader has already refused
// aliases, links, directory collisions and excessive depth.
func (tree importTree) featuredGitTree() (EvsGitOid, error) {
	if len(tree) == 0 {
		return EvsGitOid{}, errFeaturedInvalid
	}
	children := map[string]importTree{}
	entries := &EvsGitTree{}
	for path, file := range tree {
		name, rest, directory := strings.Cut(path, "/")
		if directory {
			if children[name] == nil {
				children[name] = importTree{}
			}
			children[name][rest] = file
			continue
		}
		item := EvsGitTreeEntry{Name: []byte(name), Mode: EvsGitModeFile, Oid: evsGitObjectOid(evsGitBlobKind, file.data)}
		if file.executable {
			item.Mode = EvsGitModeExecutable
		}
		entries.Entries = append(entries.Entries, item)
	}
	for name, child := range children {
		oid, err := child.featuredGitTree()
		if err != nil {
			return EvsGitOid{}, err
		}
		entries.Entries = append(entries.Entries, EvsGitTreeEntry{Name: []byte(name), Mode: EvsGitModeDirectory, Oid: oid})
	}
	return entries.Oid()
}

// The relative path starts immediately below the named folder, "." the whole
// tree. Its git tree and SHA-256 include every file below that boundary, even a
// disabled file.
func (tree importTree) featuredFolder(path string) (EvsGitOid, ProgramSha256, error) {
	folder := importTree{}
	if path == "." {
		folder = tree
	}
	for name, file := range tree {
		if relative, ok := strings.CutPrefix(name, path+"/"); ok {
			folder[relative] = file
		}
	}
	oid, err := folder.featuredGitTree()
	if err != nil {
		return EvsGitOid{}, ProgramSha256{}, errFeaturedInvalid
	}
	digest, err := folder.digest()
	return oid, digest, err
}

// Recompute each approved folder and licence on this tree at review and
// inside setup. An enabled path cannot borrow a neighbouring folder's licence.
func (self *featuredReview) verifyCheckout(checkout *importCheckout, fields *protocol.ImportFields) error {
	ref, err := self.reference()
	if err != nil || checkout == nil || fields == nil || fields.Featured == nil || fields.Featured.Name != ref.Name ||
		fields.Featured.Release != ref.Release || !bytes.Equal(fields.Featured.Sha256, ref.Sha256) {
		return errFeaturedInvalid
	}
	pin := &self.Pin
	if fields.Source != "https://github.com/"+pin.Repo || fields.Commit != pin.Commit || checkout.commit != pin.Commit ||
		hex.EncodeToString(checkout.digest[:]) != pin.TreeSha256 || !bytes.Equal(fields.TreeSha256, checkout.digest[:]) ||
		len(fields.Licences) == 0 || len(fields.Licences) > len(pin.Folders) {
		return errFeaturedInvalid
	}
	actual, err := checkout.tree.digest()
	if err != nil || actual != checkout.digest {
		return errFeaturedInvalid
	}
	expected := map[string]ProgramFeaturedFolder{}
	for _, folder := range pin.Folders {
		oid, digest, err := checkout.tree.featuredFolder(folder.Path)
		if err != nil || oid.String() != folder.Tree || hex.EncodeToString(digest[:]) != folder.Sha256 {
			return errFeaturedInvalid
		}
		if checkout.tree.licence(folder.Path) != folder.Licence {
			return fmt.Errorf("%s: %w", folder.Path, ErrProgramFeaturedLicence)
		}
		expected[folder.Path] = folder
	}
	for _, item := range pin.On {
		file, ok := checkout.tree[item.file()]
		if !ok || fmt.Sprintf("%x", sha256.Sum256(file.data)) != item.Sha256 {
			return errFeaturedInvalid
		}
	}
	for _, licence := range fields.Licences {
		if licence == nil {
			return errFeaturedInvalid
		}
		folder, ok := expected[licence.Path]
		if !ok || folder.Licence != licence.Spdx {
			return errFeaturedInvalid
		}
		delete(expected, licence.Path)
	}
	return nil
}
