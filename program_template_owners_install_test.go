//go:build !ios_extension && !sidecar_http

package sidecar_test

// The code owner in a CI gate's approved install.

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The owner the person picks in the CI gate's preview is a file of the install they approve and part of what they sign,
// so the enclave builds the very same install. No other template and no repository without a host takes one.
func TestProgramTemplateCodeOwner(t *testing.T) {
	world, standing, host, request := templateService(t)
	ctx := t.Context()
	request.CodeOwner = "@acme/build"
	if _, err := standing.PreviewTemplate(ctx, request); !errors.Is(err, sidecar.ErrProgramInvalid) {
		t.Fatalf("Guardrails took a code owner: %v", err)
	}
	request.Template = "ci-gate"
	host.snapshot.Hosted = false
	if _, err := standing.PreviewTemplate(ctx, request); !errors.Is(err, sidecar.ErrProgramInvalid) {
		t.Fatalf("a repository with no host took a code owner: %v", err)
	}
	host.snapshot.Hosted = true
	owners := func(preview *sidecar.ProgramTemplatePreview) *sidecar.ProgramTemplateChange {
		index := slices.IndexFunc(preview.Files, func(file sidecar.ProgramTemplateChange) bool { return strings.HasSuffix(file.Path, "CODEOWNERS") })
		if index < 0 {
			return nil
		}
		return &preview.Files[index]
	}
	request.CodeOwner = ""
	plain, err := standing.PreviewTemplate(ctx, request)
	if err != nil || plain.CodeOwner != "" || owners(plain) != nil {
		t.Fatalf("with no owner picked the install writes %+v: %v", owners(plain), err)
	}
	for _, wrong := range []string{"acme", "dana@example.org", "@dana\n* @cleo"} {
		request.CodeOwner = wrong
		if _, err := standing.PreviewTemplate(ctx, request); !errors.Is(err, sidecar.ErrProgramInvalid) {
			t.Fatalf("%q was taken as a code owner: %v", wrong, err)
		}
	}
	request.CodeOwner = "@acme/build"
	host.snapshot.Files["docs/CODEOWNERS"] = "* @acme/all\n"
	preview, err := standing.PreviewTemplate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	change := owners(preview)
	if change == nil || change.Path != "docs/CODEOWNERS" || change.Action != "merge" || !strings.HasPrefix(change.After, "* @acme/all\n#") ||
		!strings.HasSuffix(change.After, "\n/.github/workflows/ @acme/build\n/.ur/ @acme/build\n/docs/CODEOWNERS @acme/build\n") || preview.PreviewSha256 == plain.PreviewSha256 {
		t.Fatalf("the preview shows %+v", change)
	}
	request.PreviewSha256 = preview.PreviewSha256
	world.gate.approved = true
	result, err := standing.InstallTemplate(ctx, request, true)
	if err != nil || result.Pending != "" || host.opens != 1 {
		t.Fatalf("the approved install came to %+v after %d checkouts: %v", result, host.opens, err)
	}
	installed, err := world.store.Get(ctx, result.Program)
	if err != nil {
		t.Fatal(err)
	}
	if selected := installed.Program.Template.Selection; selected.CodeOwner != "@acme/build" || !slices.Contains(selected.Files, "docs/CODEOWNERS") {
		t.Fatalf("the person signed %+v", selected)
	}
}
