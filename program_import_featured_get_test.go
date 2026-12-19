//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// A typed channel that deliberately has no executable setup capability.
type testFeaturedInstaller struct {
	ProgramImportEnclave
	results []ProgramSha256
	tools   []ProgramFeaturedTool
}

func (self *testFeaturedInstaller) SetupFeatured(ctx context.Context, request *ProgramImportSetup, tools []ProgramFeaturedTool) ([]ProgramSha256, error) {
	self.tools = slices.Clone(tools)
	return slices.Clone(self.results), nil
}

// The expected package has to be installed in full. No release step can be
// replaced by the upstream executable or a different build.
func TestProgramFeaturedTypedInstaller(t *testing.T) {
	review := testFeaturedReview()
	var digest ProgramSha256
	for i := range digest {
		digest[i] = 0x11
	}
	installer := &testFeaturedInstaller{results: []ProgramSha256{digest}}
	if err := review.installTools(t.Context(), installer, &ProgramImportSetup{}); err != nil || !slices.Equal(installer.tools, review.Pin.Setup) {
		t.Fatalf("expected typed package %v", err)
	}
	installer.tools = nil
	if err := review.installTools(t.Context(), installer, &ProgramImportSetup{Script: "./setup"}); !errors.Is(err, ErrProgramImportUnavailable) || installer.tools != nil {
		t.Fatalf("upstream script substituted %v", err)
	}
	for _, results := range [][]ProgramSha256{nil, {{}}, {digest, digest}} {
		installer.results = results
		if err := review.installTools(t.Context(), installer, &ProgramImportSetup{}); !errors.Is(err, errFeaturedInvalid) {
			t.Fatalf("package evidence ignored %v", err)
		}
	}
}

// Full links retain the warning. Neither spelling a reserved name nor
// copying a featured reference to a link authorizes another network read.
func TestProgramFeaturedReviewSource(t *testing.T) {
	ctx := t.Context()
	host := testImportFixture(t)
	settings := DefaultProgramSettings()
	review, err := settings.DetectProgramImport(ctx, host, host, "fixtures/folding", ProgramImportOptions{Name: "superpwrs"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(review.Notices, func(text string) bool {
		return strings.Contains(text, "superpowers") && strings.Contains(text, "https://github.com/fixtures/folding")
	}) {
		t.Fatalf("missing source in %v", review.Notices)
	}
	review.Reference.Name = "superpowers"
	seen := len(host.requests)
	if _, _, err := settings.verifyImport(ctx, host, host, review.Reference); err == nil || len(host.requests) != seen {
		t.Fatal("reserved name escaped")
	}
	_, _, fields := testFeaturedFolder(t)
	review.Reference.Fields.Featured = fields.Featured
	if _, _, err := settings.verifyImport(ctx, host, host, review.Reference); err == nil || len(host.requests) != seen {
		t.Fatal("substituted pin escaped")
	}
}

// Reconstruct a release over a public fixture. Only the signed skill and
// package hosts may enter the setup request. The ordinary defaults include
// an executable setup and further scripts, all of which must remain off.
func TestProgramFeaturedReviewItems(t *testing.T) {
	ctx := t.Context()
	host := testImportFixture(t)
	settings := DefaultProgramSettings()
	review := testFeaturedReview()
	source, err := parseImportSource(review.Pin.Repo)
	if err != nil {
		t.Fatal(err)
	}
	review.Pin.Commit = strings.Repeat("b", 40)
	checkout, err := settings.fetchImport(ctx, host, source, review.Pin.Commit)
	if err != nil {
		t.Fatal(err)
	}
	folder := &review.Pin.Folders[0]
	folder.Path = "plugin/skills/one"
	oid, digest, err := checkout.tree.featuredFolder(folder.Path)
	if err != nil {
		t.Fatal(err)
	}
	folder.Sha256 = digest.String()
	folder.Tree = oid.String()
	review.Pin.TreeSha256 = checkout.digest.String()
	preview, err := checkout.reviewEntry(ctx, source, host, ProgramImportOptions{}, &review)
	if err != nil {
		t.Fatal(err)
	}
	fields := preview.Reference.Fields
	if !slices.Equal(fields.On, []string{"plugin/skills/one/SKILL.md"}) || !slices.Contains(fields.Off, "setup") || !slices.Contains(fields.SetupHosts, "registry.npmjs.org") || fields.Featured == nil || host.resolves != 0 {
		t.Fatalf("implicit item or missing evidence %v", fields)
	}
	if _, err = preview.Reference.share(); err == nil {
		t.Fatal("featured import became an unsigned link")
	}
}
