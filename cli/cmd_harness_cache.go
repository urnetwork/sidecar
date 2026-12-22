// The console shows the setting and its provider line before offering
// a write through the existing confirmed models.set path.
package main

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// An older daemon cannot confirm a retention choice. Do not echo a
// success without its positive response for the selected mode.
func (self *urHarnessView) cacheLonger(ctx context.Context, mode string) error {
	if mode != "" && mode != sidecar.HarnessCacheLongerOff && mode != sidecar.HarnessCacheLongerAuto {
		return errors.New("use /cache-longer auto or /cache-longer off")
	}
	if mode != "" && !self.person {
		return sidecar.ErrHarnessPersonOnly
	}
	before := &sidecar.InferModelsSettings{}
	if err := self.call(ctx, sidecar.DaemonMethodModelsSettings, &sidecar.DaemonModelsParams{Network: self.network}, before); err != nil {
		return err
	}
	if before.CacheLonger != sidecar.HarnessCacheLongerAuto && before.CacheLonger != sidecar.HarnessCacheLongerOff {
		return errors.New("the daemon did not return a provider retention setting")
	}
	self.notice("Longer cache where it pays is " + before.CacheLonger + ". " + sidecar.HarnessCacheLongerLine)
	if mode == "" || mode == before.CacheLonger {
		return nil
	}
	confirmed, err := confirmOnTty(self.cli, "Set Longer cache where it pays to "+mode+"?")
	if err != nil || !confirmed {
		return err
	}
	params := &sidecar.DaemonModelsSetParams{Network: self.network, InferModelsChange: sidecar.InferModelsChange{CacheLonger: &mode}}
	after := &sidecar.InferModelsSettings{}
	if err := self.call(ctx, sidecar.DaemonMethodModelsSet, params, after); err != nil {
		return err
	}
	if after.CacheLonger != mode {
		return errors.New("the daemon did not confirm the requested cache setting")
	}
	self.notice("Longer cache where it pays is now " + mode + ".")
	return nil
}
