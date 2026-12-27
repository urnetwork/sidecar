//go:build !ios_extension && !sidecar_http

// A person's own provider keys in their agents' enclaves (DESIGN-COMPUTE.md §56.4): a switch of each enclave, off at
// first, in its settings file, which the sponsor's devices write and an enclave only reads.
//
//	holds    the enclave's daemon, outside the agents' container, as a sealed copy that it asks a device of the person for
//	         and opens for one call. An agent there has the calls: under the key's limit, its models and its disclosure
//	who      the incarnation that the file names as running, of an admitted agents' enclave, while its sponsor stands and
//	         the switch is on. All of it is read again for each copy given and each opening
//	never    what the person decides: an enclave connects, replaces and removes no key, picks no model and sets no limit,
//	         and such a file that an enclave signed counts for nothing
//	the end  the switch turned off, a stop or a loss end what it held. Nobody is told to make a new key for that: only a
//	         revocation for a compromise says so, as for any device of the person that is gone
//
// A bearer key can't be used without being held, as an SSH key can by a signature made elsewhere. So this is a copy.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
)

// Shown before a Cathedral enclave gets the keys (QD-1769, §30.12).
const ProviderKeyCathedralWarning = "So on Cathedral, URnetwork's account key and Cathedral's staff could read your provider keys."

// No agents' enclave of this person's with a settings file, or one whose provider this build doesn't know.
var ErrProviderKeyEnclave = errors.New("provider key: only a cloud computer of yours that runs agents can use your keys")

// The enclave's provider has a warning, and the person wasn't shown it.
var ErrProviderKeyEnclaveWarning = errors.New("provider key: the warning of this cloud computer's provider was not shown")

// The words of the question a browser asks before an enclave gets the keys: what it does, and that Cathedral could read them.
const (
	HarnessSaveWordKeyEnclave    = "key_enclave"
	HarnessSaveWordKeysCathedral = "keys_cathedral"
)

// What knows the enclaves that may hold a copy. A seal's host without it lets none.
type providerKeyEnclaveHost interface {
	// The person whose enclave this very daemon runs, nil for any other.
	providerKeySponsor(device Id) (*Id, error)
	// Whether device is memberId's enclave now, with the switch on.
	providerKeyEnclave(device Id, memberId Id) (bool, error)
	// Whether device was an enclave and ended without a compromise, or only had its switch turned off.
	providerKeyEnclaveLeft(device Id) (bool, error)
}

// Whether file lets the incarnation device of the enclave tagged tagId hold the keys.
func providerKeyEnclaveCopy(file *EnclaveSettingsFile, tagId Id, device Id) bool {
	return planEnclaveIncarnation(file, tagId, device) && file.ProviderKeys && providerKeyEnclaveProvider(file.Provider)
}

// A provider this build doesn't know may need a warning that nobody was shown.
func providerKeyEnclaveProvider(provider string) bool {
	switch provider {
	case "cathedral", "aws", "gcp", "hippius", "lium", "reference":
		return true
	}
	return false
}

// See providerKeyEnclaveHost.
func (self *deviceSealSidecarHost) providerKeySponsor(device Id) (*Id, error) {
	state, err := self.sidecar.enclaveDaemonState()
	if err != nil {
		return nil, err
	}
	admission, ok := planEnclaveAdmission(state, device, self.sidecar.clock.Now())
	if !ok || !self.sidecar.webFetchEnclave() {
		return nil, nil
	}
	return &admission.MemberId, nil
}

// See providerKeyEnclaveHost.
func (self *deviceSealSidecarHost) providerKeyEnclave(device Id, memberId Id) (bool, error) {
	state, err := self.sidecar.enclaveDaemonState()
	if err != nil {
		return false, err
	}
	admission, ok := planEnclaveAdmission(state, device, self.sidecar.clock.Now())
	if !ok || admission.MemberId != memberId {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(self.sidecar.ctx, DefaultPlanSettings().CallTimeout)
	defer cancel()
	file, err := self.sidecar.planEnclaveFile(ctx, admission)
	if err != nil || !providerKeyEnclaveCopy(file, admission.EnclaveTagId, device) {
		return false, err
	}
	// it may have been revoked while the file was read
	current, err := self.sidecar.enclaveDaemonState()
	if err != nil {
		return false, err
	}
	fresh, ok := planEnclaveAdmission(current, device, self.sidecar.clock.Now())
	return ok && *fresh == *admission, nil
}

// See providerKeyEnclaveHost.
func (self *deviceSealSidecarHost) providerKeyEnclaveLeft(device Id) (bool, error) {
	state, err := self.state()
	if err != nil {
		return false, err
	}
	row := state.SidecarRow(device)
	return configRowEnclave(row) && len(row.GetCascades()) == 0, nil
}

// Whether a device that may hold no copy any more is one that had the key, as the person is told: every one of theirs that
// is gone, but not an enclave that simply ended.
func providerKeyTellsFormer(host deviceSealHost, device Id) (bool, error) {
	scoped, ok := host.(interface{ providerKeyLeft(device Id) (bool, error) })
	if !ok {
		return true, nil
	}
	left, err := scoped.providerKeyLeft(device)
	return !left, err
}

// See providerKeyTellsFormer.
func (self *providerKeySealHost) providerKeyLeft(device Id) (bool, error) {
	enclaves, ok := self.deviceSealHost.(providerKeyEnclaveHost)
	if !ok {
		return false, nil
	}
	return enclaves.providerKeyEnclaveLeft(device)
}

// Whether what device signed is the person's own word on a key: a device of theirs that stands and is no enclave.
func (self *ProviderKeyStore) decides(device Id, memberId Id) (bool, error) {
	enclave, err := self.sealer.host.enclave(device)
	if err != nil || enclave {
		return false, err
	}
	return self.sealer.host.consented(device, memberId)
}

// This device as one the person decides on: member, less every enclave.
func (self *ProviderKeyStore) decider() (Id, error) {
	memberId, err := self.member(true)
	if err != nil {
		return Id{}, err
	}
	me, err := self.sealer.host.self()
	if err != nil {
		return Id{}, err
	}
	decides, err := self.decides(me.SidecarId, memberId)
	if err != nil {
		return Id{}, err
	}
	if !decides {
		return Id{}, ErrProviderKeyDevice
	}
	return memberId, nil
}

// provider_key.enclave's params, and what the person answered in an app.
type ProviderKeyEnclaveArgs struct {
	Network string `json:"network,omitempty"`
	// The enclave.
	Id string `json:"id"`
	On bool   `json:"on"`
	// The warning that the person was shown, where ProviderKeyEnclave gave one.
	Warning string `json:"warning,omitempty"`
}

// One enclave's switch as it stands.
type ProviderKeyEnclaveView struct {
	Id   Id     `json:"id"`
	Name string `json:"name"`
	On   bool   `json:"on"`
	// How many provider keys the person has.
	KeyCount int `json:"key_count"`
	// What the person is shown before it is turned on; empty for nothing.
	Warning string `json:"warning,omitempty"`
}

// The switch in file, nil where it is no enclave that has one.
func providerKeyEnclaveView(file *EnclaveSettingsFile) *ProviderKeyEnclaveView {
	if file == nil || file.Role != "agents" || !providerKeyEnclaveProvider(file.Provider) {
		return nil
	}
	view := &ProviderKeyEnclaveView{Id: file.EnclaveId, Name: file.Name, On: file.ProviderKeys}
	if file.Provider == "cathedral" {
		view.Warning = ProviderKeyCathedralWarning
	}
	return view
}

// The settings of the enclave id, for this device as one the person decides on.
func (self *Sidecar) providerKeyEnclaveFile(ctx context.Context, id Id) (*ProviderKeyStore, *EnclaveSettingsStore, *EnclaveSettingsRead, error) {
	keys, err := self.ProviderKeyStore()
	if err != nil {
		return nil, nil, nil, err
	}
	if _, err := keys.decider(); err != nil {
		return nil, nil, nil, err
	}
	store, err := self.planEnclaveSettings()
	if err != nil {
		return nil, nil, nil, err
	}
	read, err := store.Read(ctx, id)
	if err != nil {
		return nil, nil, nil, err
	}
	if providerKeyEnclaveView(read.File) == nil {
		return nil, nil, nil, ErrProviderKeyEnclave
	}
	return keys, store, read, nil
}

// Whether the enclave id may use the person's keys. ErrProviderKeyEnclave for one that never can.
func (self *Sidecar) ProviderKeyEnclave(ctx context.Context, id Id) (*ProviderKeyEnclaveView, error) {
	keys, _, read, err := self.providerKeyEnclaveFile(ctx, id)
	if err != nil {
		return nil, err
	}
	entries, err := keys.List(ctx)
	if err != nil {
		return nil, err
	}
	view := providerKeyEnclaveView(read.File)
	view.KeyCount = len(entries)
	return view, nil
}

// Turns the switch of one enclave, on the person's own word. A write that another device's change overtook is refused, as
// every write of the file.
func (self *Sidecar) SetProviderKeyEnclave(ctx context.Context, args *ProviderKeyEnclaveArgs, origin SidecarActOrigin) (*ProviderKeyEnclaveView, error) {
	if origin != SidecarActConfirmed || args == nil {
		return nil, ErrProviderKeyUnconfirmed
	}
	id, err := ParseId(args.Id)
	if err != nil {
		return nil, ErrProviderKeyEnclave
	}
	keys, store, read, err := self.providerKeyEnclaveFile(ctx, id)
	if err != nil {
		return nil, err
	}
	view := providerKeyEnclaveView(read.File)
	if view.On == args.On {
		return view, nil
	}
	if args.On {
		if args.Warning != view.Warning {
			return nil, ErrProviderKeyEnclaveWarning
		}
		if err := keys.confirmEnclave(ctx, view); err != nil {
			return nil, err
		}
	}
	read.File.ProviderKeys = args.On
	if _, err := store.Write(ctx, read, read.File); err != nil {
		return nil, err
	}
	// a copy is given, or dropped, at a device's next look
	keys.poke()
	return providerKeyEnclaveView(read.File), nil
}

// Asks in a browser, where a page's script could turn it on otherwise (provider_key_presence.go). An app and ur have asked
// by now.
func (self *ProviderKeyStore) confirmEnclave(ctx context.Context, view *ProviderKeyEnclaveView) error {
	gate, asks, err := self.asksPerson()
	if err != nil || !asks {
		return err
	}
	content, err := json.Marshal(&struct {
		Word    string `json:"word"`
		Id      Id     `json:"id"`
		Warning string `json:"warning"`
	}{Word: HarnessSaveWordKeyEnclave, Id: view.Id, Warning: view.Warning})
	if err != nil {
		return err
	}
	gate.saving.content = content
	gate.saving.facts = harnessSaveFact(func(facts *harnessSaveFacts) {
		facts.part(HarnessSaveWordKeyEnclave, "a cloud computer keeps a copy of your provider keys, and its agents may use them")
		facts.name(ApprovalLineDevice, view.Name)
		// the page shows it too, but only the key origin's sheet is what the passkey answers
		if view.Warning == ProviderKeyCathedralWarning {
			facts.word(ApprovalLineDetails, ApprovalLineDetails, HarnessSaveWordKeysCathedral, "Cathedral's staff and URnetwork's account key there could read your provider keys")
		}
	})
	return gate.confirm(ctx, Id{})
}
