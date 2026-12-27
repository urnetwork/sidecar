//go:build !ios_extension && !sidecar_http && !js

// A single Get receives only a setup capability for its newly verified
// guest. Reads, the approved script and installation all happen there.
package sidecar

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The private guest is never published as a general-purpose program host.
type programImportGuest struct {
	ProgramImportEnclave
	effect *programImportEffect
	target EnclaveLifecycleTarget
	phase  string
	seal   ProgramSha256
	script string
}

// Bind setup to the actual admission record, its verified image and the
// device recorded in the bootstrap. Never derive a target from caller text.
func (self *programImportEffect) target(ctx context.Context) (EnclaveLifecycleTarget, error) {
	owner := self.owner
	if err := owner.current(ctx); err != nil {
		return EnclaveLifecycleTarget{}, err
	}
	store := owner.provider.launcher.store
	reviewed := self.attempt.review
	read, err := store.Read(ctx, reviewed.EnclaveId)
	if err != nil {
		return EnclaveLifecycleTarget{}, err
	}
	file := read.File
	target, bootstrap, err := enclaveAdmittedTarget(file, store.settings)
	if err != nil || target.EnclaveId != reviewed.EnclaveId || target.Incarnation != 1 ||
		file.Role != "agents" || file.Name != reviewed.Name || file.Shape != reviewed.Shape ||
		file.Provider != reviewed.Provider || file.Label != reviewed.Label || file.Egress != reviewed.Egress ||
		file.Keeper != nil || file.CathedralPlanLogins || file.ProviderKeys || len(file.Incarnations) != 1 ||
		file.Incarnations[0].Step != EnclaveStepRunning || file.Incarnations[0].EffectKey != self.effectKey ||
		!bytes.Equal(bootstrap.NetworkId, owner.networkId.Bytes()) || !bytes.Equal(bootstrap.SidecarId, owner.deviceId.Bytes()) ||
		!bytes.Equal(bootstrap.PayloadRootSha256, owner.provider.image.root[:]) {
		return EnclaveLifecycleTarget{}, ErrProgramImportChanged
	}
	return target, nil
}

// Open the setup session only for the admitted target and recheck it after connecting.
func (self *programImportEffect) guest(ctx context.Context) (*programImportGuest, error) {
	target, err := self.target(ctx)
	if err != nil {
		return nil, err
	}
	session, err := self.lease.setupGuest(ctx, target)
	if err != nil {
		return nil, err
	}
	if session == nil || session.AddressCheck() == nil {
		return nil, ErrProgramImportUnavailable
	}
	guest := &programImportGuest{ProgramImportEnclave: session, effect: self, target: target, phase: "fetch"}
	if err = guest.current(ctx); err != nil {
		return nil, err
	}
	return guest, nil
}

// Reject a changed owner or a replacement incarnation between setup steps.
func (self *programImportGuest) current(ctx context.Context) error {
	active, err := self.effect.target(ctx)
	if err != nil {
		return err
	}
	if active != self.target {
		return ErrProgramImportChanged
	}
	return self.effect.owner.current(ctx)
}

// Get has a pin. The runner may never look up a moving ref, even if an
// old version of a consumer tries to use this reader that way.
func (self *programImportGuest) ResolvePublicRef(context.Context, string, string) (string, error) {
	return "", ErrProgramImportChanged
}

// During fetch, require the approved commit and verify the returned host and tree root.
func (self *programImportGuest) PublicArchive(ctx context.Context, repository, commit string, limit int64) ([]byte, string, string, error) {
	fields := self.effect.attempt.detail.Import
	if self.phase != "fetch" || repository != fields.Source || commit != fields.Commit || limit <= 0 ||
		limit > self.effect.owner.settings.CompressedMaxByteCount {
		return nil, "", "", ErrProgramImportChanged
	}
	if err := self.current(ctx); err != nil {
		return nil, "", "", err
	}
	data, root, host, err := self.ProgramImportEnclave.PublicArchive(ctx, repository, commit, limit)
	expected, expectedRoot, check := programImportArchiveURL(repository, commit)
	if err != nil || int64(len(data)) > limit || check != nil || host != expected.Host || root != expectedRoot {
		return nil, "", "", ErrProgramImportChanged
	}
	return data, root, host, nil
}

// Limit guest reads to public hosts and bounded responses during fetch.
func (self *programImportGuest) PublicResource(ctx context.Context, address string, limit int64) ([]byte, error) {
	target, err := importSourceUrl(address)
	if err != nil || self.phase != "fetch" || limit <= 0 || limit > self.effect.owner.settings.CompressedMaxByteCount ||
		!importPublicHost(target.Host, false) {
		return nil, ErrProgramImportChanged
	}
	if err = self.current(ctx); err != nil {
		return nil, err
	}
	data, err := self.ProgramImportEnclave.PublicResource(ctx, address, limit)
	if err != nil || int64(len(data)) > limit {
		return nil, ErrProgramImportChanged
	}
	return data, nil
}

// Build a fresh environment from only the approved entries.
func programImportEnvironment(fields *protocol.ImportFields) map[string]string {
	env := map[string]string{}
	for _, entry := range fields.Env {
		env[entry.Name] = entry.Value
	}
	return env
}

// Reconstruct the approved tree with its exact executable bits. An
// injected script, extra environment key or path cannot be executed.
func programImportSetupMatches(request *ProgramImportSetup, fields *protocol.ImportFields) bool {
	if request == nil || fields == nil || request.Network == nil || !slices.Equal(request.Network.allowed, fields.SetupHosts) ||
		!maps.Equal(request.Environment, programImportEnvironment(fields)) {
		return false
	}
	tree := importTree{}
	for name, data := range request.Pack {
		tree[name] = importFile{data: data}
	}
	for _, name := range request.Executable {
		entry, ok := tree[name]
		if !ok || entry.executable {
			return false
		}
		entry.executable = true
		tree[name] = entry
	}
	digest, err := tree.digest()
	if err != nil || !bytes.Equal(digest[:], fields.TreeSha256) {
		return false
	}
	if request.Script != "" {
		name, ok := strings.CutPrefix(request.Script, "./")
		if !ok || !tree[name].executable || !slices.Contains(fields.On, name) {
			return false
		}
	}
	return true
}

// Recheck the approved tree, network and guest before leaving the fetch phase.
func (self *programImportGuest) prepare(ctx context.Context, request *ProgramImportSetup, featured bool) error {
	attempt := self.effect.attempt
	fields := attempt.detail.Import
	if self.phase != "fetch" || attempt.progress.Phase != "setup" || (fields.Featured != nil) != featured ||
		!programImportSetupMatches(request, fields) || request.Network.resolver != self {
		return ErrProgramImportChanged
	}
	if err := self.effect.owner.checkImportApproval(ctx, attempt); err != nil {
		return err
	}
	if err := self.current(ctx); err != nil {
		return err
	}
	self.phase = "setup"
	self.script = request.Script
	return nil
}

// Pass the verified pack to the guest without enabling featured tools.
func (self *programImportGuest) Setup(ctx context.Context, request *ProgramImportSetup) error {
	if err := self.prepare(ctx, request, false); err != nil {
		return err
	}
	return self.ProgramImportEnclave.Setup(ctx, request)
}

// A featured pack can only install its release's reviewed packages.
func (self *programImportGuest) SetupFeatured(ctx context.Context, request *ProgramImportSetup, tools []ProgramFeaturedTool) ([]ProgramSha256, error) {
	install, ok := self.ProgramImportEnclave.(ProgramFeaturedInstaller)
	if !ok || request == nil || request.Script != "" {
		return nil, ErrProgramImportUnavailable
	}
	if err := self.prepare(ctx, request, true); err != nil {
		return nil, err
	}
	review, err := currentFeaturedReview(self.effect.owner, self.effect.attempt.detail.Name)
	if err != nil || !slices.Equal(review.Pin.Setup, tools) {
		return nil, ErrProgramImportChanged
	}
	return install.SetupFeatured(ctx, request, tools)
}

// Require the approved harness command, runtime policy and exact set of enabled paths.
func (self *programImportGuest) Install(ctx context.Context, request *ProgramImportInstall) error {
	fields := self.effect.attempt.detail.Import
	if self.phase != "setup" || request == nil || request.Workspace != "/work" || request.Model != fields.Model || request.Egress != fields.Egress ||
		!slices.Equal(request.Command, importInstallCommand(fields.Harness)) || !slices.Equal(request.RuntimeHosts, fields.RuntimeHosts) ||
		!maps.Equal(request.Environment, programImportEnvironment(fields)) {
		return ErrProgramImportChanged
	}
	for _, item := range request.Off {
		if item.Enabled || slices.Contains(fields.On, item.Path) {
			return ErrProgramImportChanged
		}
	}
	enabled := make([]string, 0, len(request.Items)+1)
	if self.script != "" {
		enabled = append(enabled, strings.TrimPrefix(self.script, "./"))
	}
	for _, item := range request.Items {
		if item.Blocked || !item.Enabled || item.Kind == "setup" {
			return ErrProgramImportChanged
		}
		enabled = append(enabled, item.Path)
	}
	slices.Sort(enabled)
	if !slices.Equal(enabled, fields.On) {
		return ErrProgramImportChanged
	}
	if err := self.current(ctx); err != nil {
		return err
	}
	self.phase = "installed"
	return self.ProgramImportEnclave.Install(ctx, request)
}

// Seal the installed files before allowing a snapshot.
func (self *programImportGuest) Configuration(ctx context.Context) (map[string][]byte, error) {
	if self.phase != "installed" {
		return nil, ErrProgramImportChanged
	}
	if err := self.current(ctx); err != nil {
		return nil, err
	}
	files, err := self.ProgramImportEnclave.Configuration(ctx)
	if err != nil {
		return nil, err
	}
	self.seal, err = importConfigurationSeal(files)
	if err != nil {
		return nil, err
	}
	self.phase = "sealed"
	return files, nil
}

// Close the setup phase before saving the sealed configuration at the enclave path.
func (self *programImportGuest) Snapshot(ctx context.Context, name string, seal ProgramSha256) (ProgramSha256, error) {
	if self.phase != "sealed" || seal == (ProgramSha256{}) || seal != self.seal || name != "imports/"+self.target.EnclaveId.String()+"/snapshot.tar.zst" {
		return ProgramSha256{}, ErrProgramImportChanged
	}
	if err := self.current(ctx); err != nil {
		return ProgramSha256{}, err
	}
	self.phase = "closed"
	return self.ProgramImportEnclave.Snapshot(ctx, name, seal)
}
