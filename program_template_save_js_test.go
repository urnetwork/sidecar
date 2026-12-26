//go:build js && !ios_extension && !sidecar_http

package sidecar_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// In a browser a template is saved only when the person confirms it: with nobody to ask, and when the person closes the
// window, nothing is written, no schedule is asked for and no change is opened. The same installation, confirmed, is
// asked about once and done.
func TestProgramTemplateInABrowserTakesThePerson(t *testing.T) {
	world, standing, host, request := templateService(t)
	world.gate.approved = true
	store := testOpenProgramStore(t, world.record)
	versions := func() int {
		t.Helper()
		listed, err := store.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return len(listed)
	}
	before := versions()
	preview, err := standing.PreviewTemplate(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	refused := func(name string) {
		t.Helper()
		_, err := standing.InstallTemplate(t.Context(), request, true)
		if !errors.Is(err, sidecar.ErrSidecarActPresence) || versions() != before || len(world.gate.presented) != 0 || host.opens != 0 {
			t.Fatalf("%s: %v, %d versions of %d, %d approvals, %d opened", name, err, versions(), before, len(world.gate.presented), host.opens)
		}
	}
	sidecar.StandingWithoutSaverForTest(standing)
	refused("nobody to ask")
	person := sidecar.NewStandingSaverForTest(t, standing)
	accept := person.Refuse()
	refused("the window was closed")
	accept()
	if _, err := standing.InstallTemplate(t.Context(), request, true); err != nil || versions() != before+1 || host.opens != 1 {
		t.Fatalf("confirmed: %v, %d versions of %d, %d opened", err, versions(), before, host.opens)
	}
	if asked := person.Asked(); !slices.Equal(asked, []sidecar.HarnessSave{sidecar.HarnessSaveProgram, sidecar.HarnessSaveProgram}) {
		t.Fatalf("asked %v", asked)
	}
}
