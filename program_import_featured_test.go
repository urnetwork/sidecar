//go:build !ios_extension && !sidecar_http

// A synthetic release pin exercises every admission gate. None of its
// permissions, scanner evidence, licence claims or popularity figures is real.
package sidecar

import (
	"bytes"
	"strings"
	"testing"
)

// Synthetic evidence carried by an in-memory fixture only.
func testFeaturedReview() featuredReview {
	identity := featuredIdentities["superpowers"]
	return featuredReview{
		Release: "fixture",
		Pin: ProgramFeaturedSkill{
			Name: "superpowers", Repo: identity.repo, Category: identity.category, Commit: strings.Repeat("a", 40),
			TreeSha256: strings.Repeat("b", 64), Date: "2026-12-03", Summary: "Fixture", Detail: "Use this fixture.",
			Commands: map[string]string{"/fixture": "Run the local fixture."},
			Folders: []ProgramFeaturedFolder{{Path: "skills/fixture", Licence: "MIT", Attribution: "Test authors",
				Tree: strings.Repeat("c", 40), Sha256: strings.Repeat("d", 64)}},
			Harness: "claude", Hosts: []string{"registry.npmjs.org"}, Setup: []ProgramFeaturedTool{{
				Channel: "npm", Name: "@fixture/task", Version: "1.2.3", Host: "registry.npmjs.org", Sha256: strings.Repeat("1", 64),
			}}, Sites: []string{}, RepoBinding: "ask", ReadOn: "2026-12-10", Stars: 3, Installs: 3000,
		},
		First: "2025-01-01", IdentityVerified: true, Quiet: true, NoAccount: true, ReviewedDiff: true,
		ReviewedInstructions: true, ReviewedScripts: true, ScannedSkills: strings.Repeat("e", 64), ScannedMcp: strings.Repeat("e", 64),
	}
}

// Every entry the release ships passes every gate; an empty list is valid.
func TestProgramFeaturedRelease(t *testing.T) {
	entries, err := readFeaturedRelease(programFeaturedRelease)
	if err != nil || len(featuredIdentities) != 20 {
		t.Fatalf("the release's list %v", err)
	}
	for _, entry := range entries {
		if failed := entry.failedGates(); len(failed) != 0 {
			t.Fatalf("%s fails %v", entry.Pin.Name, failed)
		}
	}
	fixture := testFeaturedReview()
	data, err := programCanonicalJson([]featuredReview{fixture})
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := readFeaturedRelease(data); err != nil || len(entries) != 1 || entries[0].Pin.Name != "superpowers" {
		t.Fatalf("missing fixture %v", err)
	}
	duplicate, err := programCanonicalJson([]featuredReview{fixture, fixture})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		nil, []byte("null"), duplicate, append(bytes.Clone(data), ' '),
		bytes.Replace(data, []byte(`"pin":`), []byte(`"new_field":true,"pin":`), 1),
	} {
		if _, err := readFeaturedRelease(bad); err == nil {
			t.Fatal("accepted a malformed or ambiguous release")
		}
	}
}

// A vendor exception applies only to the ratio. The licence, identity and
// content gates remain mandatory for every entry.
func TestProgramFeaturedGates(t *testing.T) {
	review := testFeaturedReview()
	review.Pin.Installs++
	if review.valid() {
		t.Fatal("too many installs per star")
	}
	review.OfficialVendor = true
	if !review.valid() {
		t.Fatal("missing official vendor ratio exception")
	}
	for i, alter := range []func(*featuredReview){
		func(r *featuredReview) { r.PermissionSha256 = "not a digest" },
		func(r *featuredReview) { r.Pin.Folders[0].Licence = "none" },
		func(r *featuredReview) {
			r.Pin.Folders[0].Licence, r.PermissionSha256 = "none", strings.Repeat("a", 64)
		},
		func(r *featuredReview) { r.IdentityVerified = false },
		func(r *featuredReview) { r.Pin.Repo += "-improved" },
		func(r *featuredReview) { r.Pin.Commit = "main" },
		func(r *featuredReview) { r.Archived = true },
		func(r *featuredReview) { r.Deprecated = true },
		func(r *featuredReview) { r.First = "2026-11-30" },
		func(r *featuredReview) { r.Pin.Date = "2026-01-01" },
		func(r *featuredReview) { r.Quiet = false },
		func(r *featuredReview) { r.NoAccount = false },
		func(r *featuredReview) { r.ReviewedDiff = false },
		func(r *featuredReview) { r.ReviewedInstructions = false },
		func(r *featuredReview) { r.ReviewedScripts = false },
		func(r *featuredReview) { r.ScannedSkills = "" },
		func(r *featuredReview) { r.ScannedMcp = "true" },
		func(r *featuredReview) { r.Pin.Folders[0].Licence = "CC-BY-NC-4.0" },
		func(r *featuredReview) { r.Pin.Folders[0].Licence = "MPL-2.0" },
		func(r *featuredReview) { r.Pin.Folders[0].Attribution = "" },
		func(r *featuredReview) { r.Pin.Folders[0].Path = "../other" },
		func(r *featuredReview) { r.Pin.Hosts = []string{"127.0.0.1"} },
		func(r *featuredReview) { r.Pin.Setup[0].Channel = "script" },
		func(r *featuredReview) { r.Pin.Setup[0].Version = "latest" },
		func(r *featuredReview) { r.Pin.Setup[0].Name = "--ignore-scripts=false" },
		func(r *featuredReview) { r.Pin.Setup[0].Name = "https://example.invalid" },
	} {
		current := testFeaturedReview()
		current.OfficialVendor = true
		alter(&current)
		if current.valid() {
			t.Fatalf("gate %d allowed an unreviewed pin", i)
		}
	}
}

// Withdrawn entries keep their names. Two edits is still a warning.
func TestProgramFeaturedNames(t *testing.T) {
	for name := range featuredIdentities {
		if _, err := featuredNameReview(strings.ToUpper(name)); err == nil {
			t.Fatalf("reserved name available %s", name)
		}
	}
	for _, name := range []string{"superpower", "superpowres", "superpowers-x"} {
		if near, err := featuredNameReview(name); err != nil || near != "superpowers" {
			t.Fatalf("missing look-alike warning %s", name)
		}
	}
	if near, err := featuredNameReview("unrelated"); err != nil || near != "" {
		t.Fatal("false look-alike")
	}
}
