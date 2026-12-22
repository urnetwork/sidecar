//go:build !ios_extension && !sidecar_http

// The member's reviewed release and signed policy are independent inputs.
// Callers select a name only. An import cannot supply either input itself.
package sidecar

import (
	"context"
	"maps"
	"slices"

	"google.golang.org/protobuf/proto"
)

// The enrolled backend supplies the same policy gate as its other reads.
type ProgramFeaturedPolicy interface {
	FeaturedPolicyGate() *ComputePolicyGate
}

// A runner with no typed package installer cannot approximate it by running
// the upstream's script. Each result is the verified digest of the package
// actually installed, in order, with install hooks disabled.
type ProgramFeaturedInstaller interface {
	SetupFeatured(ctx context.Context, request *ProgramImportSetup, tools []ProgramFeaturedTool) ([]ProgramSha256, error)
}

// Read the pinned release only. The name and the verified withdrawal set
// must both permit this entry. A lookup failure cannot select a link import.
func currentFeaturedReview(policy ProgramImportPolicy, name string) (*featuredReview, error) {
	host, ok := policy.(ProgramFeaturedPolicy)
	if !ok {
		return nil, ErrProgramImportUnavailable
	}
	reviews, err := host.FeaturedPolicyGate().featuredReviews(programFeaturedRelease)
	if err != nil {
		return nil, err
	}
	for i := range reviews {
		if reviews[i].Pin.Name == name {
			return &reviews[i], nil
		}
	}
	return nil, errFeaturedInvalid
}

// Refuse stale or edited evidence before fetching from a caller-provided
// address. Link imports cannot impersonate a reserved name, even without a
// host or with the public key fields copied from an unrelated installation.
func featuredImportReview(policy ProgramImportPolicy, reference *ProgramImportReference) (*featuredReview, error) {
	if reference == nil || reference.Fields == nil {
		return nil, ErrProgramImportTree
	}
	fields := reference.Fields
	if fields.Featured == nil {
		_, err := featuredNameReview(reference.Name)
		return nil, err
	}
	review, err := currentFeaturedReview(policy, reference.Name)
	if err != nil {
		return nil, err
	}
	ref, err := review.reference()
	if err != nil || !proto.Equal(fields.Featured, ref) || fields.Source != "https://github.com/"+review.Pin.Repo ||
		fields.Ref != "" || fields.Commit != review.Pin.Commit || fields.Harness != review.Pin.Harness || fields.Repo != review.Pin.RepoBinding {
		return nil, errFeaturedInvalid
	}
	return review, nil
}

// What a share's page says program is: its own description, or for a featured skill's import, which has none, the
// release's one line for the entry it was got from. A link import has no line of its own.
func programShareDescription(program *Program) string {
	if program.Description != "" || program.Kind != ProgramKindImport || program.Import == nil || program.Import.Fields.GetFeatured() == nil {
		return program.Description
	}
	entries, err := readFeaturedRelease(programFeaturedRelease)
	if err != nil {
		return ""
	}
	for index := range entries {
		if ref, err := entries[index].reference(); err == nil && proto.Equal(program.Import.Fields.Featured, ref) {
			return entries[index].Pin.Summary
		}
	}
	return ""
}

// Which of the pack's items the entry turns on, and whether the pack has every
// folder and item the entry names. A release's builder selects by it too.
func (self *ProgramFeaturedSkill) items(found *importDetection) (map[string]bool, bool) {
	folders := map[string]bool{}
	for _, folder := range self.Folders {
		folders[folder.Path] = true
	}
	read := map[string]string{}
	for _, item := range self.On {
		read[item.Path] = item.Kind
	}
	pending := maps.Clone(folders)
	items := map[string]bool{}
	for _, item := range found.items {
		on := folders[item.Folder] && (item.Kind == "skill" || item.Kind == read[item.Path])
		items[item.Path] = on
		if on {
			delete(pending, item.Folder)
			delete(read, item.Path)
		}
	}
	return items, len(pending) == 0 && len(read) == 0
}

// All enabled items must correspond to reviewed skill folders or to items whose
// file a person read for the release. Pack setup and everything else remain off.
// A missing or shadowed item blocks this preview before any personal gate is
// requested.
func (self *featuredReview) configure(found *importDetection, checkout *importCheckout, options *ProgramImportOptions) error {
	pin := &self.Pin
	options.Name = pin.Name
	options.Harness = pin.Harness
	options.Repo = pin.RepoBinding
	options.Env = maps.Clone(pin.Env)
	var ok bool
	if options.Items, ok = pin.items(found); !ok {
		return errFeaturedInvalid
	}
	hosts := maps.Clone(checkout.hosts)
	if hosts == nil {
		return errFeaturedInvalid
	}
	for _, host := range pin.Hosts {
		hosts[host] = "reviewed package source"
	}
	options.SetupHosts = slices.Sorted(maps.Keys(hosts))
	return nil
}

// Show exactly what Get will bind. The actual checkout is read by immutable
// commit, so a moved branch never changes the selected release.
func (self *ProgramSettings) PreviewFeaturedSkill(ctx context.Context, name string) (*ProgramPackReview, error) {
	if self == nil || self.ImportHost == nil {
		return nil, ErrProgramImportUnavailable
	}
	review, err := currentFeaturedReview(self.ImportHost, name)
	if err != nil {
		return nil, err
	}
	source, err := parseImportSource(review.Pin.Repo)
	if err != nil {
		return nil, err
	}
	checkout, err := self.fetchImport(ctx, self.ImportHost, source, review.Pin.Commit)
	if err != nil {
		return nil, err
	}
	return checkout.reviewEntry(ctx, source, self.ImportHost, ProgramImportOptions{}, review)
}

// Check each result against the pinned package, with no fallback to a
// different package channel or the generic executable setup path.
func (self *featuredReview) installTools(ctx context.Context, enclave ProgramImportEnclave, request *ProgramImportSetup) error {
	installer, ok := enclave.(ProgramFeaturedInstaller)
	if !ok || request.Script != "" {
		return ErrProgramImportUnavailable
	}
	tools := self.Pin.Setup
	installed, err := installer.SetupFeatured(ctx, request, slices.Clone(tools))
	if err != nil {
		return err
	}
	if len(installed) != len(tools) {
		return errFeaturedInvalid
	}
	for i, digest := range installed {
		if digest.String() != tools[i].Sha256 {
			return errFeaturedInvalid
		}
	}
	return nil
}
