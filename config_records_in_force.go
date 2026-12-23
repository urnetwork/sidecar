// The signed records a config writer's head may hold (§7.9's Writes and records rows): a ServiceSettings by an Owner or
// an Admin, a VersioningRules by a Network admin too. Every config writer's device can push a head, an IT admin's
// among them, and readers refuse a base whose head holds a record by another signer, as a fork that stops them all. So
// nothing here waits for a reader's judgement:
//
//	sign      a device whose member's role may not sign a record signs none (configRecordSigner)
//	edit      an edit starts from the records in force: a record a pushed head holds that readers would refuse for its
//	          signer is left out, and the newest base's record, or its absence, stands in its place byte for byte. A
//	          save that keeps the settings it does not change would else sign that device's as its own
//	push      no head with such a record is pushed, whatever built the edit
//	audit     each record left out is kept beside the log this device keeps, by the config version that held it, and
//	          named to the person whose save left it out and in the change audit (AclLog)
//
// Every leg, as ConfigWriter is.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How many records left out a device keeps, the newest.
const configLeftOutMaxCount = 64

// A record a pushed config head held whose signer may not sign it, which this device's writer left out of the head it
// saved next. Its JSON is what ur's control methods answer.
type ConfigLeftOutRecord struct {
	// The record's head path: ConfigHeadServiceSettingsPath or ConfigHeadVersioningRulesPath.
	Record string `json:"record"`
	// The version of the head that held it, and of this device's head that left it out.
	ConfigVersion  uint64 `json:"config_version"`
	LeftOutVersion uint64 `json:"left_out_version"`
	// The device its Signed names, the zero id where it names none, and that device's member, nil where the network's
	// rows hold none.
	SignerId Id  `json:"signer_id"`
	MemberId *Id `json:"member_id,omitempty"`
}

// This device may not sign a ServiceSettings: it is no Owner's or Admin's standing, untagged sidecar. Nothing was signed.
var ErrServiceSettingsSigner = errors.New("only an Owner's or Admin's standing device signs ServiceSettings")

// Whether sidecarId may sign a head's record at state, as every reader judges one a head first holds
// (configHeadRecordSignedByRole): an untagged sidecar standing at the state's time, of a member whose role allow takes.
// refusal, wrapped, otherwise.
func configRecordSigner(state *ConfigState, sidecarId Id, allow func(role bridge.MemberRole) bool, refusal error) error {
	row, standing := state.standingSidecar(sidecarId, state.TimeMs())
	if !standing {
		return fmt.Errorf("%w: this device is not standing at position %d", refusal, state.Pin().GetVersion())
	}
	memberId, untagged := configRowMember(row)
	if !untagged {
		return fmt.Errorf("%w: this device is a tagged sidecar", refusal)
	}
	if !allow(state.Member(memberId).GetRole()) {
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
		allow      func(role bridge.MemberRole) bool
		refusal    error
	}{
		{path: ConfigHeadServiceSettingsPath, signed: settingsSigned, signedType: bridge.SignedType_SIGNED_SERVICE_SETTINGS,
			held: state.headSettingsRecordSha256, allow: configAdminSignerRole, refusal: ErrServiceSettingsSigner},
		{path: ConfigHeadVersioningRulesPath, signed: versioningSigned, signedType: bridge.SignedType_SIGNED_VERSIONING_RULES,
			held: state.headVersioningRulesRecordSha256, allow: configVersioningRulesSignerRole, refusal: ErrVersioningRulesSigner},
	} {
		if record.signed == nil || configHeadRecordCarried(record.held, head.recordSha256(record.path)) {
			continue
		}
		if err := configHeadRecordSignedByRole(state, record.signed, record.signedType, record.allow); err != nil {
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

// The head an edit starts from: head, version's, with each record of refused, those readers would refuse at state, as
// the newest base's head holds it, read through heads, and the records so left out.
func configHeadInForce(ctx context.Context, heads ConfigHeadReader, state *ConfigState, head *ConfigHead, version uint64,
	refused []*configRefusedRecord) (*ConfigHead, []*ConfigLeftOutRecord, error) {
	if len(refused) == 0 {
		return head, nil, nil
	}
	if heads == nil {
		return nil, nil, fmt.Errorf("%w: no config head reader", ErrConfigHeadUnavailable)
	}
	base, err := heads.ReadConfigHead(ctx, state.Base().GetConfigVersion(), state.Base().GetConfigHeadSha256())
	if err != nil {
		return nil, nil, err
	}
	leftOut := []*ConfigLeftOutRecord{}
	for _, record := range refused {
		held, err := base.fileBytes(record.path)
		if err != nil {
			return nil, nil, err
		}
		if head, err = head.WithFile(record.path, bytes.Clone(held)); err != nil {
			return nil, nil, err
		}
		left := &ConfigLeftOutRecord{Record: record.path, ConfigVersion: version}
		if signerId, err := configBaseSigner(record.signed); err == nil {
			left.SignerId = signerId
			if memberId, untagged := configRowMember(state.SidecarRow(signerId)); untagged {
				left.MemberId = &memberId
			}
		}
		leftOut = append(leftOut, left)
	}
	return head, leftOut, nil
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
