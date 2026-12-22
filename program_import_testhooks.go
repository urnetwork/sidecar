//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The seams through which a test release's featured list stands in for the one the package ships (computetest's
// FakeFeaturedRelease), and through which a device with no enclave provider holds an import. No release build has them.

package sidecar

import (
	"context"
	"maps"
)

// A featured name's repository and category.
type ProgramFeaturedIdentityForTest struct {
	Repo     string
	Category string
}

// Reads data as the release's featured list with identities as its reserved names, in place of the shipped ones, until
// restore; the list is read as a release's own is, so one the package would refuse is refused here and changes nothing.
// Call it before anything in the process reads the list.
func SetProgramFeaturedReleaseForTest(data []byte, identities map[string]ProgramFeaturedIdentityForTest) (restore func(), err error) {
	shippedRelease, shippedIdentities := programFeaturedRelease, featuredIdentities
	restore = func() { programFeaturedRelease, featuredIdentities = shippedRelease, shippedIdentities }
	programFeaturedRelease = data
	featuredIdentities = map[string]featuredIdentity{}
	for name, identity := range maps.All(identities) {
		featuredIdentities[name] = featuredIdentity{repo: identity.Repo, category: identity.Category}
	}
	if _, err := readFeaturedRelease(data); err != nil {
		restore()
		return func() {}, err
	}
	return restore, nil
}

// Saves the import that a Get of reference makes, as the personal host does once enclave's snapshot is bound: the one
// writer of an import's first version, and its checks.
func SaveProgramImportForTest(ctx context.Context, store *ProgramStore, reference *ProgramImportReference, enclave Id, snapshot ProgramSha256) (*Program, error) {
	state := &ProgramImportProgress{programId: NewId(), Phase: "ready", Seal: snapshot, Reference: reference.clone()}
	state.Reference.Enclave, state.Reference.Snapshot = enclave.String(), snapshot.String()
	if err := store.saveNewImport(ctx, state); err != nil {
		return nil, err
	}
	return state.definition(state.programId, &store.settings)
}
