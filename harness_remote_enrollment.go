//go:build !ios_extension && !sidecar_http

// Which entries of the signed configuration end a target's scope. A scope is pinned to the state it was found under. An
// agent's own repo, or any other repo, is a new entry too, and it changes no right to reach a host.
package sidecar

import (
	"context"
	"maps"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether scope still stands, under the state it is pinned to or a later one of the same log that holds the same
// enrollment. Every other pin of the scope is checked as it is. Only the entries since may have made repos.
func remoteHarnessScopeStands(ctx context.Context, scope *MemberTeamScope) bool {
	if scope.SettledCurrent(ctx) {
		return true
	}
	if scope.log == nil {
		return false
	}
	for state := scope.log.State(); state != scope.state && ctx.Err() == nil; {
		if !sameHarnessEnrollment(scope.state, state) {
			return false
		}
		moved := *scope
		moved.state = state
		if moved.SettledCurrent(ctx) {
			return true
		}
		// Refused under the newest state. Another entry may have followed it meanwhile.
		next := scope.log.State()
		if next == state {
			return false
		}
		state = next
	}
	return false
}

// Whether after extends before and names the same members, devices, keys, delegations, settings and access rules.
// Repos are left out: who may read one is judged where it is read.
func sameHarnessEnrollment(before, after *ConfigState) bool {
	if before == nil || after == nil || after.networkId != before.networkId || !after.OnChain(before.Pin()) {
		return false
	}
	return after.threshold == before.threshold && sameConfigRow(before.settings, after.settings) &&
		sameConfigRow(before.headSettings, after.headSettings) &&
		maps.EqualFunc(before.members, after.members, sameConfigRow) &&
		maps.EqualFunc(before.sidecars, after.sidecars, sameConfigRow) &&
		maps.EqualFunc(before.keys, after.keys, sameConfigRow) &&
		maps.EqualFunc(before.delegations, after.delegations, sameConfigRow) &&
		maps.EqualFunc(before.tagClaims, after.tagClaims, sameConfigRow) &&
		sameAclApartFromRepos(before.aclRows, after.aclRows)
}

// States share the rows no entry changed, so most compare by their pointers alone.
func sameConfigRow[M interface {
	comparable
	proto.Message
}](before, after M) bool {
	return before == after || proto.Equal(before, after)
}

// Compare every field but the repos, those a later version adds included.
func sameAclApartFromRepos(before, after *protocol.AclRows) bool {
	if before == after {
		return true
	}
	a, b := before.ProtoReflect(), after.ProtoReflect()
	fields := a.Descriptor().Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		if field.Name() == protoreflect.Name("repos") {
			continue
		}
		if a.Has(field) != b.Has(field) || !a.Get(field).Equal(b.Get(field)) {
			return false
		}
	}
	return string(a.GetUnknown()) == string(b.GetUnknown())
}
