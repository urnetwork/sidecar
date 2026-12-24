//go:build !ios_extension

// The base a network's tag:mail indexers wait for once its mail is turned on. Their kind default compiles into rules
// over the mail repos a base folds (aclCompiler.compileKindRules), so a config head that named tag:mail before the
// network had any mail names no indexer: each could neither read the network's mailcfg nor deposit, and answered every
// letter 451, until a head was next saved. The network's mailcfg is a config writer's to create (§8.8), so the device
// that turned the network's mail on publishes that base itself; the rules then stand for each later mail repo
// (AclState.addMailIndexerRights).

package sidecar

import (
	"context"
	"fmt"
)

// Publishes the base the network's mail indexers wait for (ConfigWriter.FoldForMailIndexers), through the writer kept
// for what a person confirmed (ConfigClient.ConfirmedWriter), as `ur mail enable` and an app's own switch are. Nothing
// where no ConfigClient is installed, this device writes no config head, or no rule waits. Its error stands for a base
// that did not land: the next enable asks again.
func (self *Sidecar) foldForMailIndexers(ctx context.Context) error {
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok {
		return nil
	}
	client := authority.client
	writer, state := client.ConfirmedWriter(), client.State()
	if writer == nil || state == nil || !state.IsConfigWriter(writer.args.SidecarId) {
		return nil
	}
	acl, err := state.Acl()
	if err != nil {
		return err
	}
	if !acl.mailIndexersUnnamed() {
		return nil
	}
	pin, err := writer.FoldForMailIndexers(ctx)
	if err != nil {
		return fmt.Errorf("name the network's mail indexers: %w", err)
	}
	if pin != nil {
		self.log.Infof("[mail]the network's mail indexers are named in the base at %d", pin.GetVersion())
	}
	return nil
}
