//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Personal control methods for saved human inputs (§37.18). A person
// adding at a terminal chooses an HTTPS origin already admitted for one
// of their connections. Enclave destinations are admitted only by the
// human-input dialog on an attested session. No method returns a value.
package sidecar

import "context"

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
					return struct{}{}, store.saveChosen(ctx, params.Name, params.Choice, params.Value)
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
