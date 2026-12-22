//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The folder object id is git hash-object -t tree over the fixture's two
// levels. The independent compact, sorted leaf strings retain the modes.
func testFeaturedFolder(t *testing.T) (*featuredReview, *importCheckout, *protocol.ImportFields) {
	t.Helper()
	review := testFeaturedReview()
	review.Pin.Folders[0].Tree = "a907db27f9f3df57a2d5c38793e10ff7d1228c53"
	review.Pin.Folders[0].Sha256 = "98fe7767df5cdeef81e7a1653b2a5256c3f3f207fe33508db2600a7b49a99002"
	review.Pin.TreeSha256 = "1c2544033a687e079ac84c54e75717bc7eaa8718426621d7f706b8b6beebb74b"
	tree := importTree{
		"LICENSE":                    {data: []byte("MIT License\n")},
		"skills/fixture/SKILL.md":    {data: []byte("Test skill\n")},
		"skills/fixture/tools/check": {data: []byte("Test executable\n"), executable: true},
	}
	digest, err := tree.digest()
	if err != nil {
		t.Fatal(err)
	}
	checkout := &importCheckout{tree: tree, commit: review.Pin.Commit, digest: digest}
	ref, err := review.reference()
	if err != nil {
		t.Fatal(err)
	}
	fields := &protocol.ImportFields{
		Source: "https://github.com/" + review.Pin.Repo, Commit: review.Pin.Commit, TreeSha256: digest[:], Featured: ref,
		Licences: []*protocol.ImportLicence{{Path: "skills/fixture", Spdx: "MIT"}},
	}
	return &review, checkout, fields
}

// A matching whole-tree digest alone cannot substitute for the release's
// per-folder evidence or the person's current approved licence.
func TestProgramFeaturedFolderEvidence(t *testing.T) {
	review, checkout, fields := testFeaturedFolder(t)
	if err := review.verifyCheckout(checkout, fields); err != nil {
		t.Fatal(err)
	}
	for name, alter := range map[string]func(*featuredReview, *importCheckout, *protocol.ImportFields){
		"mode": func(_ *featuredReview, c *importCheckout, _ *protocol.ImportFields) {
			file := c.tree["skills/fixture/tools/check"]
			file.executable = false
			c.tree["skills/fixture/tools/check"] = file
		},
		"extra file": func(_ *featuredReview, c *importCheckout, _ *protocol.ImportFields) {
			c.tree["skills/fixture/ignored"] = importFile{}
		},
		"licence": func(_ *featuredReview, _ *importCheckout, f *protocol.ImportFields) {
			f.Licences[0].Spdx = "Apache-2.0"
		},
		"folder boundary": func(_ *featuredReview, _ *importCheckout, f *protocol.ImportFields) {
			f.Licences[0].Path = "skills/fixture-2"
		},
		"same commit changed setup": func(r *featuredReview, _ *importCheckout, _ *protocol.ImportFields) { r.Pin.Setup[0].Version = "2.0.0" },
		"other release":             func(_ *featuredReview, _ *importCheckout, f *protocol.ImportFields) { f.Featured.Release = "fixture-2" },
		"other repository": func(_ *featuredReview, _ *importCheckout, f *protocol.ImportFields) {
			f.Source = "https://github.com/unrelated/superpowers"
		},
		"other commit": func(_ *featuredReview, c *importCheckout, _ *protocol.ImportFields) {
			c.commit = strings.Repeat("e", 40)
		},
		"wrong git pin": func(r *featuredReview, _ *importCheckout, f *protocol.ImportFields) {
			r.Pin.Folders[0].Tree = strings.Repeat("e", 40)
			f.Featured, _ = r.reference()
		},
		"wrong digest pin": func(r *featuredReview, _ *importCheckout, f *protocol.ImportFields) {
			r.Pin.Folders[0].Sha256 = strings.Repeat("e", 64)
			f.Featured, _ = r.reference()
		},
		"wrong release licence": func(r *featuredReview, _ *importCheckout, f *protocol.ImportFields) {
			r.Pin.Folders[0].Licence = "Apache-2.0"
			f.Licences[0].Spdx = "Apache-2.0"
			f.Featured, _ = r.reference()
		},
	} {
		review, checkout, fields := testFeaturedFolder(t)
		alter(review, checkout, fields)
		err := review.verifyCheckout(checkout, fields)
		if fields.Featured == nil || err == nil {
			t.Errorf("incorrect evidence control %s", name)
		}
		// only the pinned files' own licence is told apart from a tree that isn't the pin's (CO-102)
		if errors.Is(err, ErrProgramFeaturedLicence) != (name == "wrong release licence") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
