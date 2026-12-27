//go:build !ios_extension && !sidecar_http

// The exits that one sidecar of the network may leave by, for choosing one (DESIGN-COMPUTE §11.8, §17.9's egress spec).

package sidecar

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// See BridgeFiler.EgressExits.
type BridgeEgressExits struct {
	// By name, those without one last.
	ExitIds []Id
	// What the network calls each of its sidecars and tags that has a name.
	Names map[Id]string
}

// The name of what a state's exit names, sidecar:<id> or tag:<id>, its id where it has none, and "" for no exit.
func (self *BridgeEgressExits) name(exit string) string {
	id, ok := enclaveEgressExitId(exit)
	if !ok {
		return ""
	}
	return cmp.Or(self.Names[id], id.String())
}

// The exits that sidecarId may leave by at the newest verified state, as its own compile has it (bridgeCompiler.egress): a
// standing sidecar whose exit route is in force, not on its way out, and which a rule lets it use.
func (self *BridgeFiler) EgressExits(ctx context.Context, sidecarId Id) (*BridgeEgressExits, error) {
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	acl, err := view.state.Acl()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileNoState, err)
	}
	exits := &BridgeEgressExits{Names: map[Id]string{}}
	var local *AclLocalPolicy
	if self.args.AclLocal != nil {
		if local = self.args.AclLocal(); local != nil {
			for _, name := range local.Names {
				if tag, ok := strings.CutPrefix(name.Text, enclaveEgressTagPrefix); ok {
					exits.Names[name.Id] = tag
				}
			}
		}
	}
	rows := []*bridge.SidecarRow{}
	for _, id := range view.state.SidecarIds() {
		rows = append(rows, view.state.SidecarRow(id))
	}
	if view.head != nil {
		table, err := view.head.Names()
		if err != nil {
			return nil, err
		}
		labels, err := ConfigNames(table, rows, nil)
		if err != nil {
			return nil, err
		}
		for id, label := range labels {
			exits.Names[id] = label
		}
	}
	t := view.state.TimeMs()
	compiler := &bridgeCompiler{
		local: &BridgeCompileLocal{SidecarId: sidecarId, Community: view.policy.community()}, settings: self.compileSettings(),
		state: view.state, acl: acl, aclLocal: local, ledger: view.ledger, t: t, now: time.UnixMilli(t),
		self: sidecarId, selfSubject: AclSidecarSubject(sidecarId), hasDocument: acl.HasDocument(),
		selfTagged:   0 < len(view.state.SidecarRow(sidecarId).GetTagIds()),
		grantActions: view.state.grantActionsAtHead(view.head), grantOpenings: map[string]*bridgeCompileGrantOpening{},
		grantRoutes: map[string]*AclLocalRule{}, compiled: &BridgeCompiled{},
	}
	compiler.grantDetails = &aclStateGrantDetails{actions: compiler.grantActions, networkId: view.state.NetworkId(), repoKeyAt: self.repoKeyAt()}
	for _, exitId := range view.state.SidecarIds() {
		if exitId == sidecarId {
			continue
		}
		if row, standing := view.state.standingSidecar(exitId, t); !standing || compiler.pairedReachOnly(row) {
			continue
		}
		if ruleId, drainingSince, _, usable := compiler.egressExit(exitId); usable && ruleId != nil && drainingSince == 0 {
			exits.ExitIds = append(exits.ExitIds, exitId)
		}
	}
	slices.SortFunc(exits.ExitIds, func(a Id, b Id) int {
		nameA, nameB := exits.Names[a], exits.Names[b]
		if (nameA == "") != (nameB == "") {
			return cmp.Compare(len(nameB), len(nameA))
		}
		return cmp.Or(strings.Compare(nameA, nameB), a.Cmp(b))
	})
	return exits, nil
}
