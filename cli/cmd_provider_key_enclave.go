package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar"
)

// ur provider-key enclave: whether one cloud computer's agents may use the person's provider keys (DESIGN-COMPUTE.md
// §56.4). With neither on nor off it says how the switch stands.
func (self *urProviderKeys) enclave(ctx context.Context, idText string, on bool, off bool) error {
	id, err := sidecar.ParseId(idText)
	if err != nil {
		return errors.New("choose one cloud computer by its id: ur enclave ls")
	}
	params := &sidecar.ProviderKeyEnclaveArgs{Network: self.network, Id: id.String()}
	view := &sidecar.ProviderKeyEnclaveView{}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodProviderKeyEnclave, params, false, view); err != nil {
		return err
	}
	name := sidecar.HarnessSanitizeLine(view.Name)
	if on || off {
		params.On = on
		question := fmt.Sprintf("Stop the agents on %s from using your provider keys?", name)
		if on {
			params.Warning = view.Warning
			question = fmt.Sprintf("%s keeps a copy of your provider keys, out of its agents' reach. Let its agents use them, up to each key's limit?", name)
			if view.Warning != "" {
				question = sidecar.HarnessSanitizeLine(view.Warning) + " " + question
			}
		}
		if err := self.confirm(question); err != nil {
			return err
		}
		view = &sidecar.ProviderKeyEnclaveView{}
		if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodProviderKeySetEnclave, params, true, view); err != nil {
			return err
		}
	}
	if self.json {
		return printUrComputeJson(self.cli, view)
	}
	if view.On {
		self.cli.printf("The agents on %s may use your provider keys.\n", name)
		return nil
	}
	self.cli.printf("The agents on %s don't use your provider keys.\n", name)
	return nil
}
