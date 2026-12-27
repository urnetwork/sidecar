// What of a base the log alone gives, and no config head: the members with their roles, the sidecars, delegations,
// registered keys, open proposals, designations, ring, enclave tags, own roles' rights and stores given over to the hosted
// store its rows hold as of its fold, and the number of signatures its header names (DESIGN §7.9's base row). Every verifier present at the base holds them itself, api and
// the gates that open no head included, so none takes them on the word of the one device that signed the base: a reader
// that opens the head compiles it and compares the rows whole (CheckConfigBase), and the others compare this part. A
// device that starts at a base holds no log to compare with: where it opens the head, the log's entries in it give this
// part again (config_records_replay.go), and otherwise it takes it on api's check.

package sidecar

import (
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The rows of a base that rows, the log's at its fold, give, in compile's order.
func configLogPart(rows *ConfigCompileRows) (*bridge.ProjectionRows, error) {
	var sortErr error
	part := &bridge.ProjectionRows{
		Members:        configSortRows(rows.Members, (*bridge.MemberRow).GetMemberId, "members", &sortErr),
		Sidecars:       configSortRows(rows.Sidecars, (*bridge.SidecarRow).GetSidecarId, "sidecars", &sortErr),
		Delegations:    configSortRows(rows.Delegations, (*bridge.DelegationRow).GetDelegationId, "delegations", &sortErr),
		RegisteredKeys: configSortRows(rows.RegisteredKeys, (*bridge.KeyRow).GetKeyId, "registered_keys", &sortErr),
		Proposals:      configSortRows(rows.Proposals, (*bridge.ProposalRow).GetProposalId, "proposals", &sortErr),
		Indexers:       configSortRows(rows.Indexers, configIndexerRowKey, "indexers", &sortErr),
		Ring:           configSortRows(rows.Ring, configRingRowKey, "ring", &sortErr),
		TagClaims:      configSortRows(rows.TagClaims, (*bridge.TagClaimRow).GetTagId, "tag_claims", &sortErr),
		RoleRights:     configSortRows(rows.RoleRights, (*bridge.RoleRightsRow).GetRoleId, "role_rights", &sortErr),
		RoleFollows:    configSortRows(rows.RoleFollows, configRoleFollowRowKey, "role_follows", &sortErr),
		HostedMerges:   configSortRows(rows.HostedMerges, (*bridge.HostedMergeRow).GetSourceGenesisSha256, "hosted_merges", &sortErr),
	}
	return part, sortErr
}

// Refuses rows of a base whose log part is not the log's own at the base's fold, which held gives (foldRows).
func configCheckLogPart(rowsBytes []byte, held *ConfigCompileRows) error {
	rows := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(rowsBytes, rows); err != nil {
		return fmt.Errorf("rows: %w", err)
	}
	part, err := configLogPart(held)
	if err != nil {
		return err
	}
	return configCompareLogPart(rows, part)
}

// Refuses rows whose log part is not part, a configLogPart's.
func configCompareLogPart(rows *bridge.ProjectionRows, part *bridge.ProjectionRows) error {
	for _, c := range []struct {
		name  string
		equal bool
	}{
		{name: "members", equal: configRowsEqual(rows.GetMembers(), part.GetMembers())},
		{name: "sidecars", equal: configRowsEqual(rows.GetSidecars(), part.GetSidecars())},
		{name: "delegations", equal: configRowsEqual(rows.GetDelegations(), part.GetDelegations())},
		{name: "registered_keys", equal: configRowsEqual(rows.GetRegisteredKeys(), part.GetRegisteredKeys())},
		{name: "proposals", equal: configRowsEqual(rows.GetProposals(), part.GetProposals())},
		{name: "indexers", equal: configRowsEqual(rows.GetIndexers(), part.GetIndexers())},
		{name: "ring", equal: configRowsEqual(rows.GetRing(), part.GetRing())},
		{name: "tag_claims", equal: configRowsEqual(rows.GetTagClaims(), part.GetTagClaims())},
		{name: "role_rights", equal: configRowsEqual(rows.GetRoleRights(), part.GetRoleRights())},
		{name: "role_follows", equal: configRowsEqual(rows.GetRoleFollows(), part.GetRoleFollows())},
		{name: "hosted_merges", equal: configRowsEqual(rows.GetHostedMerges(), part.GetHostedMerges())},
	} {
		if !c.equal {
			return fmt.Errorf("rows: %s are not the log's at the fold", c.name)
		}
	}
	return nil
}

// Whether two lists of rows are the same messages in the same order.
func configRowsEqual[R proto.Message](a []R, b []R) bool {
	return slices.EqualFunc(a, b, func(a R, b R) bool { return proto.Equal(a, b) })
}

// Refuses a base after which another number of signatures would do. Only an AdminSet changes it, and next, the state the
// base gives with its tail applied again, holds every AdminSet before does. What counts is the number both need
// (ConfigState.Threshold): 0 and 1 are the same while an AdminSet has at most two Owners and Admins, and 0 and 2 past.
func configCheckBaseThreshold(before *ConfigState, next *ConfigState) error {
	k, _ := before.Threshold()
	if nextK, _ := next.Threshold(); nextK != k {
		return fmt.Errorf("after the base %d signatures would do where the log needs %d", nextK, k)
	}
	return nil
}
