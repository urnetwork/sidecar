// The signed records a config writer's head may hold (§7.9's Writes and records rows): a ServiceSettings by an Owner or
// an Admin, a VersioningRules by a Network admin too. Every config writer's device can push a head, an IT admin's
// among them, and readers refuse a base whose head holds a record by another signer, as a fork that stops them all. So
// nothing here waits for a reader's judgement. Nor may every one of those devices change what its head holds
// (config_base_changes.go), and the next base publishes whatever head stands there, under its own signer's name:
//
//	sign      a device whose member's role may not sign a record signs none (configRecordSigner)
//	edit      an edit starts from the records in force: a record a pushed head holds that readers would refuse for its
//	          signer is left out, and the newest base's record, or its absence, stands in its place byte for byte. A
//	          save that keeps the settings it does not change would else sign that device's as its own
//	pushed    with the team_roles feature on, the heads pushed since the newest base are judged by their pushers: what
//	          a pusher's member may not change is left out in the same way, the access policy, an older record put back
//	          or the bridge's files among it. What they may change stands, and a preview names who did
//	suspended what a device pushed that is suspended when the save is made, or whose person is, is left out in the same way,
//	          with the feature or without: it was pushed before anybody knew, and nobody's yes to another change takes it in
//	push      no head with such a record is pushed, whatever built the edit
//	audit     each record left out is kept beside the log this device keeps, by the config version that held it, and
//	          named to the person whose save left it out and in the change audit (AclLog)
//
// Every leg, as ConfigWriter is.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How many records left out a device keeps, the newest.
const configLeftOutMaxCount = 64

// Something a pushed config head held that this device's writer left out of the head it saved next: a record whose signer
// may not sign it, or a part of the head its pusher may not change. Its JSON is what ur's control methods answer.
type ConfigLeftOutRecord struct {
	// The record's head path, ConfigHeadServiceSettingsPath or ConfigHeadVersioningRulesPath, or the part's first
	// (configHeadParts): one of those, ConfigHeadPolicyPath for the access policy with all its files, or
	// ConfigHeadBridgeBlockPath for the bridge's files that an Owner or Admin changes.
	Record string `json:"record"`
	// The version of the head that held it, and of this device's head that left it out.
	ConfigVersion  uint64 `json:"config_version"`
	LeftOutVersion uint64 `json:"left_out_version"`
	// The device that signed the record or pushed the head, the zero id where none is named, and that device's member,
	// nil where the network's rows hold none.
	SignerId Id  `json:"signer_id"`
	MemberId *Id `json:"member_id,omitempty"`
}

// What is told of a record that a version leaves out: its name, that version and who signed it.
func newConfigLeftOutRecord(state *ConfigState, record string, version uint64, signed *bridge.Signed) *ConfigLeftOutRecord {
	left := &ConfigLeftOutRecord{Record: record, ConfigVersion: version}
	if signerId, err := configBaseSigner(signed); err == nil {
		left.SignerId = signerId
		if memberId, untagged := configRowMember(state.SidecarRow(signerId)); untagged {
			left.MemberId = &memberId
		}
	}
	return left
}

// This device may not sign a ServiceSettings: it is no Owner's or Admin's standing, untagged sidecar. Nothing was signed.
var ErrServiceSettingsSigner = errors.New("only an Owner's or Admin's standing device signs ServiceSettings")

// Whether sidecarId may sign a head's record at state, as every reader judges one a head first holds
// (configHeadRecordSignedBy): an untagged sidecar standing at the state's time, of a member whom allow takes.
// refusal, wrapped, otherwise.
func configRecordSigner(state *ConfigState, sidecarId Id, allow configRecordSigns, refusal error) error {
	row, standing := state.standingSidecar(sidecarId, state.TimeMs())
	if !standing {
		return fmt.Errorf("%w: this device is not standing at position %d", refusal, state.Pin().GetVersion())
	}
	memberId, untagged := configRowMember(row)
	if !untagged {
		return fmt.Errorf("%w: this device is a tagged sidecar", refusal)
	}
	if !allow(state, memberId) {
		return fmt.Errorf("%w: this device's member holds another role", refusal)
	}
	return nil
}

// A head's record readers would refuse for its signer, and why.
type configRefusedRecord struct {
	path   string
	signed *bridge.Signed
	err    error
	// what a save answers a device that may not sign the record
	refusal error
}

// The ServiceSettings and VersioningRules of head that readers would refuse in a base that lands on state
// (CheckConfigBase): each one the newest base's head does not hold, whose signer may not sign it there. At a state that
// opened no head no record can be told from one it carries, so it is refused, to be tried again: a writer stands on
// none after base 1, since its client publishes only states whose every base's head it opened, a base whose head it
// can't read being withheld, and hands a joining device's rows-only states to the key client alone (ConfigClient.State).
func configHeadRecordsRefused(state *ConfigState, head *ConfigHead) ([]*configRefusedRecord, error) {
	refused := []*configRefusedRecord{}
	if !state.headSettingsKnown {
		return nil, fmt.Errorf("%w: the newest base's config head is not open on this device yet, try again", ErrConfigHeadUnavailable)
	}
	_, settingsSigned, err := head.ServiceSettings()
	if err != nil {
		return nil, err
	}
	_, versioningSigned, err := head.VersioningRules()
	if err != nil {
		return nil, err
	}
	for _, record := range []struct {
		path       string
		signed     *bridge.Signed
		signedType bridge.SignedType
		held       []byte
		allow      configRecordSigns
		refusal    error
	}{
		{path: ConfigHeadServiceSettingsPath, signed: settingsSigned, signedType: bridge.SignedType_SIGNED_SERVICE_SETTINGS,
			held: state.headSettingsRecordSha256, allow: configAdminSigns, refusal: ErrServiceSettingsSigner},
		{path: ConfigHeadVersioningRulesPath, signed: versioningSigned, signedType: bridge.SignedType_SIGNED_VERSIONING_RULES,
			held: state.headVersioningRulesRecordSha256, allow: configPolicySigns, refusal: ErrVersioningRulesSigner},
	} {
		if record.signed == nil || configHeadRecordCarried(record.held, head.recordSha256(record.path)) {
			continue
		}
		if err := configHeadRecordSignedBy(state, record.signed, record.signedType, record.allow); err != nil {
			refused = append(refused, &configRefusedRecord{
				path: record.path, signed: record.signed, err: fmt.Errorf("%w: %s: %w", ErrConfigHeadMismatch, record.path, err),
				refusal: record.refusal,
			})
		}
	}
	return refused, nil
}

// What a save tells the person whose device, sidecarId, signed a record among refused and pushed it while they could
// still sign it, nil for none.
func configOwnRecordRefused(refused []*configRefusedRecord, sidecarId Id) error {
	for _, record := range refused {
		if signerId, err := configBaseSigner(record.signed); err == nil && signerId == sidecarId {
			return fmt.Errorf("%w, so nothing was saved: %w", ErrConfigWriterRoleChanged, record.refusal)
		}
	}
	return nil
}

// What a save tells the person whose device pushed a change while its member might still make it.
func configOwnChangeRefused(err error) error {
	if !errors.Is(err, ErrConfigBaseChange) {
		return err
	}
	return fmt.Errorf("%w, so nothing was saved: %w", ErrConfigWriterRoleChanged, err)
}

// The pushes of the config repo's main ref: every ConfigHeadRef.
type configHeadPushReader interface {
	ConfigHeadPushes(ctx context.Context, after uint64, through uint64) ([][]byte, error)
}

// The heads a save stands on.
type configHeadsInForce struct {
	// what an edit starts from: the ref's newest head without what readers would refuse for its signer or its pusher may
	// not change, the newest base's in its place
	head *ConfigHead
	// the newest base's head, which every device goes by
	published *ConfigHead
	leftOut   []*ConfigLeftOutRecord
	// what others changed since the newest base, and may, which the next base publishes
	pending []*ConfigLeftOutRecord
}

// The heads a save by sidecarId stands on where the ref's newest head is head, version's. recordsRefused answers the
// records readers would refuse at state (configHeadRecordsRefused).
func newConfigHeadsInForce(ctx context.Context, heads ConfigHeadReader, pushes configHeadPushReader, state *ConfigState, sidecarId Id,
	head *ConfigHead, version uint64, recordsRefused func(state *ConfigState, head *ConfigHead) ([]*configRefusedRecord, error)) (*configHeadsInForce, error) {
	inForce := &configHeadsInForce{head: head, published: head}
	if base := state.Base(); version != base.GetConfigVersion() {
		if heads == nil {
			return nil, fmt.Errorf("%w: no config head reader", ErrConfigHeadUnavailable)
		}
		var err error
		if inForce.published, err = heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256()); err != nil {
			return nil, err
		}
		if state.AuthFeatureOn(AuthFeatureTeamRoles) || len(state.aclRows.GetSuspensions()) != 0 {
			if err := inForce.judgePushes(ctx, heads, pushes, state, sidecarId, version); err != nil {
				return nil, err
			}
		}
	}
	refused, err := recordsRefused(state, inForce.head)
	if err != nil {
		return nil, err
	}
	for _, record := range refused {
		if inForce.head, err = inForce.head.withFileOf(record.path, inForce.published); err != nil {
			return nil, err
		}
		inForce.leftOut = append(inForce.leftOut, newConfigLeftOutRecord(state, record.path, version, record.signed))
	}
	return inForce, nil
}

// Judges the heads pushed after the newest base by their pushers: each part of the ref's newest head stands as the last
// pusher left it whose member may change that part and who isn't suspended, and as in the newest base's head where there is
// none. A writer
// pushes only what it found standing and its own change, so its member's right covers the whole part.
func (self *configHeadsInForce) judgePushes(ctx context.Context, heads ConfigHeadReader, pushes configHeadPushReader, state *ConfigState,
	sidecarId Id, version uint64) error {
	if pushes == nil {
		return fmt.Errorf("%w: nothing says who pushed config head %d", ErrConfigHeadUnavailable, version)
	}
	after := state.Base().GetConfigVersion()
	signedPushes, err := pushes.ConfigHeadPushes(ctx, after, version)
	if err != nil {
		return err
	}
	if version < after || uint64(len(signedPushes)) != version-after {
		return fmt.Errorf("%w: %d pushes for config versions %d to %d", ErrConfigHeadConflict, len(signedPushes), after, version)
	}
	signed, statements := make([]*bridge.Signed, len(signedPushes)), make([]*protocol.EvsPush, len(signedPushes))
	for i, signedPush := range signedPushes {
		signed[i], statements[i] = &bridge.Signed{}, &protocol.EvsPush{}
		if err := proto.Unmarshal(signedPush, signed[i]); err != nil {
			return fmt.Errorf("%w: push %d: %w", ErrConfigHeadConflict, i, err)
		}
		if err := proto.Unmarshal(signed[i].GetBody(), statements[i]); err != nil {
			return fmt.Errorf("%w: push %d: %w", ErrConfigHeadConflict, i, err)
		}
	}

	// of each part, the head it stands as in, what was left out since, and who else changed it last
	sources := slices.Repeat([]*ConfigHead{self.published}, len(configHeadParts))
	leftOut := make([][]*ConfigLeftOutRecord, len(configHeadParts))
	pending := make([]*ConfigLeftOutRecord, len(configHeadParts))
	newest, before := self.head, self.published
	for i := range signed {
		at, atVersion := newest, after+uint64(i)+1
		if atVersion != version {
			// the push after it signs the chain that names it
			if at, err = heads.ReadConfigHead(ctx, atVersion, statements[i+1].GetBaseChain()); err != nil {
				return err
			}
		}
		pusherId, err := configBaseSigner(signed[i])
		if err != nil {
			return fmt.Errorf("%w: push %d: %w", ErrConfigHeadConflict, i, err)
		}
		suspended := state.suspendsWriter(pusherId)
		for k, part := range configHeadParts {
			changed := !part.same(before, at)
			switch {
			case !suspended && configBaseMayChange(state, pusherId, part.allow):
				sources[k], leftOut[k] = at, nil
				if changed {
					pending[k] = nil
					if pusherId != sidecarId {
						pending[k] = newConfigLeftOutRecord(state, part.name(), atVersion, signed[i])
					}
				}
			case changed:
				leftOut[k] = append(leftOut[k], newConfigLeftOutRecord(state, part.name(), atVersion, signed[i]))
			}
		}
		before = at
	}
	for k, part := range configHeadParts {
		if !part.same(sources[k], newest) {
			if self.head, err = part.replaced(self.head, sources[k]); err != nil {
				return err
			}
			self.leftOut = append(self.leftOut, leftOut[k]...)
		}
		if pending[k] != nil && !part.same(sources[k], self.published) {
			self.pending = append(self.pending, pending[k])
		}
	}
	return nil
}

// Keeps the records this device's writer left out of a head it pushed, and those authlog/ held at a
// restart, the newest configLeftOutMaxCount; the next save to authlog/, at the base that names the head at the latest,
// writes them.
func (self *ConfigClient) keepLeftOut(records []*ConfigLeftOutRecord) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kept := append(slices.Clone(self.leftOut), records...)
	self.leftOut = kept[max(len(kept)-configLeftOutMaxCount, 0):]
}

// The records this device's writer left out of its heads, oldest first, those of config versions past after. The caller
// must not change them.
func (self *ConfigClient) recordsLeftOut(after uint64) []*ConfigLeftOutRecord {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	records := []*ConfigLeftOutRecord{}
	for _, record := range self.leftOut {
		if after < record.ConfigVersion {
			records = append(records, record)
		}
	}
	return records
}
