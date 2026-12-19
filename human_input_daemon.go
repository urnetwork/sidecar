//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Personal control methods for saved human inputs (§37.18). A person
// adding at a terminal chooses an HTTPS origin already admitted for one
// of their connections. Enclave destinations are admitted only by the
// human-input dialog on an attested session. No method returns a value.
package sidecar

import (
	"context"
	"slices"
)

// Read-only views and the two separately confirmed mutations.
const (
	HumanSecretsMethodList    = "secrets.list"
	HumanSecretsMethodChoices = "secrets.choices"
	HumanSecretsMethodAdd     = "secrets.add"
	HumanSecretsMethodRemove  = "secrets.remove"
)

// A personal control request on the selected network.
type HumanSecretsParams struct {
	Network string `json:"network,omitempty"`
}

// The terminal displays both the account's local label and the origin.
type HumanSecretChoice struct {
	Label       string           `json:"label"`
	Destination HumanDestination `json:"destination"`
}

// Only the add call carries private bytes.
type HumanSecretAddParams struct {
	Network string            `json:"network,omitempty"`
	Name    string            `json:"name"`
	Choice  HumanSecretChoice `json:"choice"`
	Value   []byte            `json:"value"`
}

// The daemon reply walk must reject all copies, including nested ones.
func (self *HumanSecretAddParams) daemonSecret() {}

// Bind removal to the item shown when the person confirmed.
type HumanSecretRemoveParams struct {
	Network string      `json:"network,omitempty"`
	Shown   HumanSecret `json:"shown"`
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

// Refuse every command, including list and choices, before attempting to
// read metadata or credentials unless this is the person's control call.
func HumanSecretsDaemonMethods(underHarness func(context.Context, *DaemonCall) bool) []*DaemonMethod {
	methods := []*DaemonMethod{}
	for _, name := range []string{HumanSecretsMethodList, HumanSecretsMethodChoices, HumanSecretsMethodAdd, HumanSecretsMethodRemove} {
		change := name == HumanSecretsMethodAdd || name == HumanSecretsMethodRemove
		methods = append(methods, &DaemonMethod{
			Name: name, Network: true, Confirm: change,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if name == HumanSecretsMethodAdd {
					defer clear(call.Params)
				}
				if err := redactionsPersonCall(ctx, call, underHarness, change); err != nil {
					return nil, err
				}
				store, err := call.Sidecar.humanSecretStore()
				if err != nil {
					return nil, err
				}
				switch name {
				case HumanSecretsMethodAdd:
					params := &HumanSecretAddParams{}
					defer func() { clear(params.Value) }()
					if err := harnessDaemonParams(call, params); err != nil {
						return nil, err
					}
					choices, err := store.choices(ctx)
					if err != nil || !slices.Contains(choices, params.Choice) {
						return nil, ErrHumanInputUnavailable
					}
					field := HumanInputField{Label: params.Name, Kind: "text"}
					return struct{}{}, store.Save(ctx, params.Choice.Destination, field, params.Value)
				case HumanSecretsMethodRemove:
					params := &HumanSecretRemoveParams{}
					if err := harnessDaemonParams(call, params); err != nil {
						return nil, err
					}
					return struct{}{}, store.erase(ctx, params.Shown)
				default:
					if err := harnessDaemonParams(call, &HumanSecretsParams{}); err != nil {
						return nil, err
					}
					if name == HumanSecretsMethodChoices {
						return store.choices(ctx)
					}
					return store.listSaved(ctx)
				}
			},
		})
	}
	return methods
}
