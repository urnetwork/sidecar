//go:build !ios_extension && !sidecar_http

// Settings › Privacy › Saved secrets (T41) sees only metadata. The
// platform owns the control surface and confirmation. A native application
// cannot display, edit or fill a saved input through these methods. It can
// save one that the person types there, for a service they connected. A
// browser's saves wait for the person's presence key.
package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"unicode/utf8"
)

// The word and the line of a private value's save, beside
// harness_save_facts.go's.
const (
	HarnessSaveWordPrivateValue = "private_value"
	// What the person's agents ask for it by.
	HarnessSaveFactPrivateName = "private_name"
)

// One place that a value can be saved for. The person sees both the
// account's local label and the origin.
type HumanSecretChoice struct {
	Label       string           `json:"label"`
	Destination HumanDestination `json:"destination"`
}

// Whether a saved input can have this name. A call names it in a stand-in.
func HumanSecretNameValid(name string) bool {
	return DefaultHumanInputSettings().labelValid(name)
}

// Whether a value can be saved at all: text that isn't empty or too long.
func HumanSecretValueValid(value []byte) bool {
	return 0 < len(value) && len(value) <= DefaultDeviceSealSettings().ValueMaxByteCount && utf8.Valid(value)
}

// Return the current member's names, destinations and times in name order.
func (self *Sidecar) SavedHumanInputs(ctx context.Context) ([]HumanSecret, error) {
	if self == nil || !self.RedactionsPersonal() {
		return nil, ErrRedactionsTagged
	}
	store, err := self.humanSecretStore()
	if err != nil {
		return nil, err
	}
	return store.listSaved(ctx)
}

// Erase the specific entry shown when the person confirmed removal. A
// later use invalidates the view and a new confirmation must be obtained.
// A redaction remains on each device which used the saved input.
func (self *Sidecar) EraseSavedHumanInput(ctx context.Context, shown HumanSecret) error {
	if self == nil || !self.RedactionsPersonal() {
		return ErrRedactionsTagged
	}
	if !shown.valid() {
		return ErrHumanInputField
	}
	store, err := self.humanSecretStore()
	if err != nil {
		return err
	}
	return store.erase(ctx, shown)
}

// Every address of the services that the member connected, in the order
// of the connections. Enclave inputs are saved in the enclave's dialog.
func (self *Sidecar) HumanInputChoices(ctx context.Context) ([]HumanSecretChoice, error) {
	if self == nil || !self.RedactionsPersonal() {
		return nil, ErrRedactionsTagged
	}
	store, err := self.humanSecretStore()
	if err != nil {
		return nil, err
	}
	return store.choices(ctx)
}

// Save what the person typed under name for choice, as HumanInputChoices
// listed it, and redact it on this device for good. Each use is confirmed
// apart. The caller clears value, of which nothing is kept.
func (self *Sidecar) SaveHumanInput(ctx context.Context, name string, choice HumanSecretChoice, value []byte) error {
	if self == nil || !self.RedactionsPersonal() {
		return ErrRedactionsTagged
	}
	store, err := self.humanSecretStore()
	if err != nil {
		return err
	}
	return store.saveChosen(ctx, name, choice, value)
}

// Intersect the record's hosts with the current definition on both the
// list and the write. An arbitrary caller-supplied URL is never trusted.
func (self *humanSecretStore) choices(ctx context.Context) ([]HumanSecretChoice, error) {
	entries, err := self.store.List(ctx)
	if err != nil {
		return nil, ErrHumanInputUnavailable
	}
	result := []HumanSecretChoice{}
	for _, entry := range entries {
		connection := entry.Connection
		definition, err := self.store.Definition(connection)
		if err != nil || definition == nil {
			continue
		}
		for _, host := range definition.Narrow(connection.ApiHosts, connection.FeatureNames()).ApiHosts {
			destination := humanServiceDestination(host, entry.RepoId)
			if destination.bound() {
				result = append(result, HumanSecretChoice{Label: connection.Label, Destination: destination})
			}
		}
	}
	return result, nil
}

// A choice that isn't offered any more is refused before anything is written.
func (self *humanSecretStore) saveChosen(ctx context.Context, name string, choice HumanSecretChoice, value []byte) error {
	choices, err := self.choices(ctx)
	if err != nil || !slices.Contains(choices, choice) {
		return ErrHumanInputUnavailable
	}
	if err := self.confirmChosen(ctx, name, choice); err != nil {
		return err
	}
	return self.Save(ctx, choice.Destination, HumanInputField{Label: name, Kind: "text"}, value)
}

// Has the person confirm in a browser which service may get what they typed,
// at which address and under which name. The value is in no line and in
// nothing that is signed: the key origin's own sheet took it. Nobody is asked
// for a name that the store would refuse anyway.
func (self *humanSecretStore) confirmChosen(ctx context.Context, name string, choice HumanSecretChoice) error {
	if self.gate == nil {
		return nil
	}
	content, err := json.Marshal(&struct {
		Name   string            `json:"name"`
		Choice HumanSecretChoice `json:"choice"`
	}{Name: name, Choice: choice})
	if err != nil {
		return ErrHumanInputUnavailable
	}
	gate, err := self.gate(&harnessSaving{save: HarnessSavePrivateValue, content: content, facts: harnessSaveFact(func(facts *harnessSaveFacts) {
		facts.part(HarnessSaveWordPrivateValue, "a private value is saved for a service").name(ApprovalLineService, choice.Label)
		facts.name(ApprovalFieldUrl, choice.Destination.Origin).name(HarnessSaveFactPrivateName, name)
	})})
	if err != nil || gate.confirmed {
		return err
	}
	saved, err := self.listSaved(ctx)
	if err != nil || !HumanSecretNameValid(name) || slices.ContainsFunc(saved, func(other HumanSecret) bool { return other.Name == name }) {
		return ErrHumanInputUnavailable
	}
	return gate.confirm(ctx, choice.Destination.ConnectionId)
}
