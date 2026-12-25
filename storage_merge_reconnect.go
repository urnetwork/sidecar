//go:build !ios_extension && !sidecar_http

// Which clients of a second device's own store have to be connected again once it is merged into the network's hosted
// store (owner decisions 1347 and 1394): what the page names before the person agrees to the merge.
//
// The merge lets nobody in. A client that the store's own log alone admits has no way in afterwards. One that both logs
// admit goes on by the network's, unless it only deposits into a repo that goes over under its own id: what it holds of
// that repo's keys is of the old log, no form reaches it, and it seals nothing for another log (gkm_dropkey.go). So
// each of the two is set up anew, with a new keychain, and given its rights on the folders by the network's log.
//
//	depositing  the ones among them that only deposit into such a repo, which the page names with a sentence of their
//	            own: they deliver nothing there until then. Set up with a new keychain, one begins at the first
//	            generation of the network's log; its old keychain stays refused, since its records are of the old log
//	not named   a client that has no way into the store today, removed, parked or expired; one that the network's log
//	            removed, which stays out; an ephemeral one, which joins anew each time by itself
//	names       the client's name in the store's config, else its tags and the start of its id, else the id. Names are for
//	            people, so a table that doesn't read leaves its clients to their ids
//
// Both states are verified ones, and nothing is written. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// How much of a client's id tells it apart beside its tags.
const storageMergeReconnectIdCharacterCount = 8

// The clients to connect again after a merge, each list in name order.
type StorageMergeReconnect struct {
	// Every one of them.
	Names []string
	// Those of Names that only deposit into a repo that goes over.
	DepositingNames []string
}

// Who has to be connected again, at the newest states of the store's own log and of the network's. head is the store's
// config, nil where this device holds none, and repoIds are the store's repos that go over under their own ids.
func StorageMergeReconnects(source *ConfigState, head *ConfigHead, destination *ConfigState, repoIds []Id, now time.Time) (*StorageMergeReconnect, error) {
	acl, err := source.Acl()
	if err != nil {
		return nil, err
	}
	names := storageMergeClientNames(source, head)
	reconnect := &StorageMergeReconnect{Names: []string{}, DepositingNames: []string{}}
	for _, sidecarId := range source.SidecarIds() {
		row, standing := source.standingSidecar(sidecarId, now.UnixMilli())
		if !standing || row.GetEphemeral() {
			continue
		}
		isDepositing := slices.ContainsFunc(repoIds, func(repoId Id) bool {
			rights := acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceGkm, now).Rights
			return rights.Has(AclEvsDeposit) && !rights.Has(AclEvsRead)
		})
		admitted := destination.SidecarRow(sidecarId)
		if admitted != nil && bytes.Equal(admitted.GetIdentityKeySha256(), row.GetIdentityKeySha256()) &&
			(admitted.GetRevokedAt() != 0 || !isDepositing) {
			continue
		}
		name := names(sidecarId)
		reconnect.Names = append(reconnect.Names, name)
		if isDepositing {
			reconnect.DepositingNames = append(reconnect.DepositingNames, name)
		}
	}
	slices.Sort(reconnect.Names)
	slices.Sort(reconnect.DepositingNames)
	return reconnect, nil
}

// What a person knows each client of state by.
func storageMergeClientNames(state *ConfigState, head *ConfigHead) func(sidecarId Id) string {
	labels := map[Id]string{}
	tagNames := map[Id]string{}
	if head != nil {
		if table, err := head.Names(); err == nil {
			if resolved, err := ConfigNames(table, state.Rows().GetSidecars(), state.TeamScopeLabels()); err == nil {
				labels = resolved
			}
		}
		tags := &protocol.ConfigAtomTable{}
		if err := aclSaveDecode(head, ConfigHeadTagsPath, tags); err == nil {
			for _, tag := range tags.GetAtoms() {
				if tagId, err := IdFromBytes(tag.GetAtomId()); err == nil {
					tagNames[tagId] = AclSelector{Kind: AclSelectorTag, Name: tag.GetName()}.String()
				}
			}
		}
	}
	return func(sidecarId Id) string {
		if label := labels[sidecarId]; label != "" {
			return label
		}
		parts := []string{}
		for _, tagId := range state.sidecarAdmission(sidecarId).TagIds {
			if tagName := tagNames[tagId]; tagName != "" {
				parts = append(parts, tagName)
			}
		}
		if len(parts) == 0 {
			return sidecarId.String()
		}
		slices.Sort(parts)
		return strings.Join(append(parts, sidecarId.String()[:storageMergeReconnectIdCharacterCount]), " ")
	}
}
