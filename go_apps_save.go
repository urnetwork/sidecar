//go:build !ios_extension && !sidecar_http

package sidecar

// go_apps_save.go -- what a person lets a Go app do that takes their presence key in a browser (owner decision 1294): to
// open an address, and to spend more in a day. It is asked for where the vault's file is written, as harness_save.go has
// it, so no call of a page gets around it. To start one on another device takes it too: that one goes on there while no
// page is open. Nothing else of a Go app takes it: not to run one in the page or to stop one, not to withdraw a permission,
// not a smaller budget.

import (
	"context"
	"fmt"
)

// Has the person confirm that a file may open the addresses among permissions, before each try to write them. Without an
// address there is nothing to confirm.
func (self *GoApps) confirmPublish(key string, name string, sha256 string, permissions []*GoAppPermission) func(ctx context.Context) error {
	if saving := goAppPublishSaving(key, sha256, permissions); saving != nil {
		saving.facts = goAppPublishFacts(name, self.parts.names(), permissions)
		return self.parts.confirmSave(saving)
	}
	return func(context.Context) error { return nil }
}

// The devices' names; none where nothing knows any.
func (self *goAppsParts) names() map[Id]string {
	if self.deviceNames == nil {
		return nil
	}
	return self.deviceNames()
}

// Which file of which Go app opens what, on which device, for whom and how long. Nil for none.
func goAppPublishSaving(key string, sha256 string, permissions []*GoAppPermission) *harnessSaving {
	content := []byte(nil)
	for _, permission := range permissions {
		if permission.Area != goAppAreaTls {
			continue
		}
		deviceId := Id{}
		if permission.DeviceId != nil {
			deviceId = *permission.DeviceId
		}
		content = fmt.Appendf(content, "%q %q %s %d\n", permission.Thing, permission.Audience, deviceId, permission.ExpiresMillis)
	}
	if content == nil {
		return nil
	}
	return &harnessSaving{save: HarnessSaveGoAppPublish, content: fmt.Appendf(nil, "%q %s\n%s", key, sha256, content)}
}

// What the person confirms with a start on another device: which file there, and the addresses it keeps from the file
// before.
func goAppRunOnSaving(key string, sha256 string, deviceId Id, kept []*GoAppPermission) *harnessSaving {
	content := fmt.Appendf(nil, "%q %s %s\n", key, sha256, deviceId)
	if publish := goAppPublishSaving(key, sha256, kept); publish != nil {
		content = append(content, publish.content...)
	}
	return &harnessSaving{save: HarnessSaveGoAppRunOn, content: content}
}

// What the person confirms with a daily budget.
func goAppBudgetSaving(key string, nanoUsd int64) *harnessSaving {
	return &harnessSaving{save: HarnessSaveGoAppBudget, content: fmt.Appendf(nil, "%q %d", key, nanoUsd)}
}

// Has the person confirm a save of their Go apps, in the vault that they are kept in.
func (self *Sidecar) confirmGoAppSave(saving *harnessSaving) func(ctx context.Context) error {
	store := &goAppVault{sidecar: self}
	return self.confirmVaultSave(saving, func() (Id, error) {
		repo, err := store.repo()
		if err != nil {
			return Id{}, err
		}
		return repo.RepoId(), nil
	})
}

// Has the person confirm a save once, over the vault that vaultIdOf says it goes to. A write that is tried again asks
// nothing more, unless the vault is another one by then: the answer isn't good for that.
func (self *Sidecar) confirmVaultSave(saving *harnessSaving, vaultIdOf func() (Id, error)) func(ctx context.Context) error {
	gate, gateErr := self.openHarnessSave(saving)
	var confirmedId *Id
	return func(ctx context.Context) error {
		if gateErr != nil {
			return gateErr
		}
		if gate.waits(nil) {
			vaultId, err := vaultIdOf()
			if err != nil {
				return err
			}
			if err := gate.confirm(ctx, vaultId); err != nil {
				return err
			}
			confirmedId = &vaultId
		}
		if confirmedId == nil {
			// an app's own confirmation stands before the save
			return nil
		}
		// the person took their time, and may use another network by now
		vaultId, err := vaultIdOf()
		if err != nil {
			return err
		}
		if vaultId != *confirmedId {
			return fmt.Errorf("%w: it was given for another vault", ErrSidecarActPresence)
		}
		return nil
	}
}
