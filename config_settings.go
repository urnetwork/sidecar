// §7.9's ServiceSettings: a record that rides config heads alone, signed by an Owner's or Admin's device, taking effect
// at the base that names its head. DESIGN-DETAILS 5.2.3 splits it by who judges by it:
//
//	rows       self_admit and scim_signer compile into ProjectionRows.settings, which every verifier, api and the
//	             gates included, judges by, so a rows-only reader reaches a full reader's verdict on a member's own
//	             admission (owner decision 112; question details-5-settings-in-rows, built on its recommendation);
//	             and so do auth_features, the authorization features the head turns on, which every reader holds at
//	             its base (DESIGN-COMPUTE §16.6; acl_compute_features.go)
//	head only  team_mail, stale_leaf_days (90), witness_bound_hours (72, refused outside 24-168), directory, and the
//	             Settings fields mail_strict (off), record_cost (on) and record_required (off), which only devices
//	             read: a rows-only reader reports them unknown; and time_zone (none), which no server is to learn
//	             (config_time_zone.go)
//
// directory is reserved at M2 and ignored (D-PHASE-9), and a head holding VersioningRules applies nothing from it at
// format 1 and still applies (owner decision 164): nothing here reads either. A full reader holds a base's rows to its
// head's settings: rows whose settings are not the head's are a fork.
//
// The Settings fields (owner decisions 302, 304, 305; QD-204) are 7 to 9, reserved before M2's freeze as directory was,
// so a reader whose config.proto lacks them skips them as unknown fields and reads every other field as before.
// record_cost is RecordCostMode, whose zero reads as on, since a bool's zero cannot say on (SelfAdmitMode's pattern).
// Where the head cannot be opened, each reads its closed value through ConfigTeamSettings: mail_strict off, so no mail
// claims strict_custom_mx; record_cost off, so cost stays in the vault; record_required off, so nothing requires
// fail-closed hooks on a head this device cannot read, and ur install and ur status say it is not known.
//
// Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret. On every leg.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §7.9's ServiceSettings defaults and bounds (QD-702): the format's values, which every reader holds alike, so changing
// one is a format change no deployment makes on one side alone.
type ConfigServiceFormatSettings struct {
	// stale_leaf_days where a head leaves it 0, in days: 90 (§10.9's stale Removes).
	StaleLeafDays uint32
	// witness_bound_hours where a head leaves it 0, in hours: 72 (D-TRUST-10, owner decision 129).
	WitnessBoundHours uint32
	// The hours a head's witness_bound_hours other than 0 lies within, inclusive: 24 to 168. A head outside them forks
	// its base.
	WitnessBoundMinHours uint32
	WitnessBoundMaxHours uint32
}

// The format's values, the only source of their defaults. A fresh value each call, sharing nothing mutable.
func DefaultConfigServiceFormatSettings() *ConfigServiceFormatSettings {
	return &ConfigServiceFormatSettings{
		StaleLeafDays:        90,
		WitnessBoundHours:    72,
		WitnessBoundMinHours: 24,
		WitnessBoundMaxHours: 168,
	}
}

// Checks a ServiceSettings a head holds: known enum values, record_cost's among them, a witness_bound_hours of 0 (the
// default) or within the format's bounds, a scim_signer of none or a sidecar_id, and team_scopes each a binding of
// QD-059's shape, in label order with no label twice (QD-1163); whether its bindings keep the base's is compile's
// (configCompileTeamScopes). directory is ignored at M2, so its values are not judged, and mail_strict and
// record_required are bools, either value good. implicit_tag_inventory_sha256 is none or a 32-byte commitment, and one
// only beside implicit_tag_owners' bit, which an activation writes together (QD-1754); whether it seals the head's
// tags file is the compile's (acl_compile_implicit_tags.go).
func CheckServiceSettings(settings *protocol.ServiceSettings) error {
	if settings == nil {
		return nil
	}
	format := DefaultConfigServiceFormatSettings()
	if _, known := protocol.TeamMailMode_name[int32(settings.GetTeamMail())]; !known {
		return fmt.Errorf("%w: team_mail %d", ErrConfigRule, settings.GetTeamMail())
	}
	if _, known := protocol.SelfAdmitMode_name[int32(settings.GetSelfAdmit())]; !known {
		return fmt.Errorf("%w: self_admit %d", ErrConfigRule, settings.GetSelfAdmit())
	}
	if _, known := protocol.GoAppsMode_name[int32(settings.GetGoApps())]; !known {
		return fmt.Errorf("%w: go_apps %d", ErrConfigRule, settings.GetGoApps())
	}
	if _, known := protocol.DirectLinksMode_name[int32(settings.GetDirectLinks())]; !known {
		return fmt.Errorf("%w: direct_links %d", ErrConfigRule, settings.GetDirectLinks())
	}
	if zone := settings.GetTimeZone(); zone != nil && !configTimeZoneName(zone.GetName()) {
		return fmt.Errorf("%w: a time_zone that is no name", ErrConfigRule)
	}
	if hours := settings.GetWitnessBoundHours(); hours != 0 && (hours < format.WitnessBoundMinHours || format.WitnessBoundMaxHours < hours) {
		return fmt.Errorf("%w: witness_bound_hours %d outside %d-%d", ErrConfigRule, hours, format.WitnessBoundMinHours, format.WitnessBoundMaxHours)
	}
	if scimSigner := settings.GetScimSigner(); len(scimSigner) != 0 && len(scimSigner) != len(Id{}) {
		return fmt.Errorf("%w: a scim_signer of %d bytes", ErrConfigRule, len(scimSigner))
	}
	if _, known := protocol.RecordCostMode_name[int32(settings.GetRecordCost())]; !known {
		return fmt.Errorf("%w: record_cost %d", ErrConfigRule, settings.GetRecordCost())
	}
	scopes := settings.GetTeamScopes()
	for i, scope := range scopes {
		if err := configCheckTeamScope(scope); err != nil {
			return fmt.Errorf("%w: team_scopes[%d]: %w", ErrConfigRule, i, err)
		}
		if 0 < i && scopes[i-1].GetLabel() >= scope.GetLabel() {
			return fmt.Errorf("%w: team_scopes out of label order or repeated", ErrConfigRule)
		}
	}
	if sealed := settings.GetImplicitTagInventorySha256(); len(sealed) != 0 {
		if len(sealed) != sha256.Size {
			return fmt.Errorf("%w: an implicit_tag_inventory_sha256 of %d bytes", ErrConfigRule, len(sealed))
		}
		if settings.GetAuthFeatures()&uint32(AuthFeatureImplicitTagOwners) == 0 {
			return fmt.Errorf("%w: an implicit_tag_inventory_sha256 without implicit_tag_owners", ErrConfigRule)
		}
	}
	return nil
}

// Whether a time_zone's name may stand in a head: 1 to 64 printable ASCII bytes with no space. Whether there is such a
// zone isn't judged, since a newer release may know one that this doesn't, and a refusal would part the readers.
func configTimeZoneName(name string) bool {
	return 0 < len(name) && len(name) <= 64 && strings.IndexFunc(name, func(c rune) bool { return c <= ' ' || '~' < c }) < 0
}

// The settings a head's ServiceSettings compiles to in rows: self_admit, scim_signer, auth_features, go_apps and
// direct_links, the zero value for none. A build from before auth_features compiles rows without it, so its compile of a base turning a feature on
// differs from the base's rows and it goes no further there (§16.6's older row).
func ConfigProjectionSettings(settings *protocol.ServiceSettings) *bridge.ProjectionSettings {
	return &bridge.ProjectionSettings{
		SelfAdmit:    uint32(settings.GetSelfAdmit()),
		ScimSigner:   bytes.Clone(settings.GetScimSigner()),
		AuthFeatures: settings.GetAuthFeatures(),
		GoApps:       uint32(settings.GetGoApps()),
		DirectLinks:  uint32(settings.GetDirectLinks()),
	}
}

// Checks the settings rows carry, as every reader takes them: a self_admit value SelfAdmitMode names and a scim_signer
// of none or a sidecar_id.
func configCheckRowsSettings(settings *bridge.ProjectionSettings) error {
	if _, known := protocol.SelfAdmitMode_name[int32(settings.GetSelfAdmit())]; !known {
		return fmt.Errorf("rows: settings.self_admit %d", settings.GetSelfAdmit())
	}
	if _, known := protocol.GoAppsMode_name[int32(settings.GetGoApps())]; !known {
		return fmt.Errorf("rows: settings.go_apps %d", settings.GetGoApps())
	}
	if _, known := protocol.DirectLinksMode_name[int32(settings.GetDirectLinks())]; !known {
		return fmt.Errorf("rows: settings.direct_links %d", settings.GetDirectLinks())
	}
	if scimSigner := settings.GetScimSigner(); len(scimSigner) != 0 && len(scimSigner) != len(Id{}) {
		return fmt.Errorf("rows: settings.scim_signer of %d bytes", len(scimSigner))
	}
	return nil
}

// Whether a full reader's rows carry its head's settings: what compile writes from the head (DESIGN-DETAILS 5.2.3).
func configRowsSettingsMatch(rows *bridge.ProjectionSettings, head *protocol.ServiceSettings) bool {
	return proto.Equal(configRowsSettingsOrDefault(rows), ConfigProjectionSettings(head))
}

// The settings rows carry, the zero value for none.
func configRowsSettingsOrDefault(settings *bridge.ProjectionSettings) *bridge.ProjectionSettings {
	if settings == nil {
		return &bridge.ProjectionSettings{}
	}
	return settings
}

// The ServiceSettings values every verifier judges by, from the newest base's rows; the zero value before base 1 and
// for a head that holds none, so the defaults hold. The caller must not change it.
func (self *ConfigState) Settings() *bridge.ProjectionSettings {
	return configRowsSettingsOrDefault(self.settings)
}

// The newest base's config head's ServiceSettings, nil when it holds none, so the defaults hold; known is false at a
// reader that could not open the head (a rows-only one), which only devices' head-only values need. The caller must
// not change it.
func (self *ConfigState) HeadSettings() (settings *protocol.ServiceSettings, known bool) {
	return self.headSettings, self.headSettingsKnown
}

// Whether the network's self_admit is on (owner decision 112): unset or on. Every verifier knows it from rows.
func (self *ConfigState) SelfAdmit() bool {
	if unrecorded := self.asksUnrecorded(); unrecorded != nil {
		return unrecorded.lets(func(base *ConfigState) bool { return base.SelfAdmit() })
	}
	return self.Settings().GetSelfAdmit() != uint32(protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF)
}

// ServiceSettings.scim_signer: the sidecar_id of the admin's indexer that signs SCIM's MemberRevokes (7.6), false for
// none.
func (self *ConfigState) ScimSigner() (Id, bool) {
	scimSigner, err := IdFromBytes(self.Settings().GetScimSigner())
	return scimSigner, err == nil
}

// stale_leaf_days (§10.9's stale Removes), the format's default unless the head sets it; false at a reader that could
// not open the head.
func (self *ConfigState) StaleLeafDays() (uint32, bool) {
	if !self.headSettingsKnown {
		return 0, false
	}
	if days := self.headSettings.GetStaleLeafDays(); days != 0 {
		return days, true
	}
	return DefaultConfigServiceFormatSettings().StaleLeafDays, true
}

// witness_bound_hours (D-TRUST-10, owner decision 129), the format's default unless the head sets it within the
// format's bounds, which a head outside them cannot, since its base forks; false at a reader that could not open the
// head.
func (self *ConfigState) WitnessBoundHours() (uint32, bool) {
	if !self.headSettingsKnown {
		return 0, false
	}
	if hours := self.headSettings.GetWitnessBoundHours(); hours != 0 {
		return hours, true
	}
	return DefaultConfigServiceFormatSettings().WitnessBoundHours, true
}

// A network's Settings fields as a device honors them (§7.9; owner decisions 302, 305; QD-204), each a closed value
// where the head cannot be opened: see the file header.
type ConfigTeamSettings struct {
	// The config names a team record or a team directory, live or not: a Team's network, in which team-create's first
	// Owner device files both (owner decision 303; D-TEAM-28). A personal network names neither.
	Team bool
	// This device opened the newest base's config head, so the fields below are the head's.
	Known bool
	// §15.4's mail.strict: off unless the head sets it.
	MailStrict bool
	// Per-run cost totals go to the team record as well as the vault (RECORD.md section 6.3's row 28): on unless the
	// head turns it off (owner decision 302).
	RecordCost bool
	// Each member's ur install writes fail-closed hooks, and the daemon's config check reads a fail-open install
	// as changed (§16.7; owner decision 305): off unless the head sets it.
	RecordRequired bool
	// The members' Go apps may join the network: on unless the head turns them off (CO-201).
	GoApps bool
	// Two devices of the network reach each other directly where they can: on unless the head turns it off
	// (config_direct_links.go).
	DirectLinks bool
}

// The newest base's Settings fields as this state holds them, with their defaults where the head leaves them unset and
// their closed values where it could not be opened.
func (self *ConfigState) TeamSettings() *ConfigTeamSettings {
	honored := &ConfigTeamSettings{Team: self.teamNetwork(), Known: self.headSettingsKnown}
	if !self.headSettingsKnown {
		return honored
	}
	honored.MailStrict = self.headSettings.GetMailStrict()
	honored.RecordCost = self.headSettings.GetRecordCost() != protocol.RecordCostMode_RECORD_COST_MODE_OFF
	honored.RecordRequired = self.headSettings.GetRecordRequired()
	honored.GoApps = self.headSettings.GetGoApps() != protocol.GoAppsMode_GO_APPS_MODE_OFF
	honored.DirectLinks = self.headSettings.GetDirectLinks() != protocol.DirectLinksMode_DIRECT_LINKS_MODE_OFF
	return honored
}

// Whether the state names a team record or a team directory, live, deleted or shredded (ConfigTeamSettings.Team).
func (self *ConfigState) teamNetwork() bool {
	acl, err := self.aclOf(nil)
	if err != nil {
		return false
	}
	return acl.teamNetwork()
}

// A Team projection retains its directory or team record even after their deletion.
func (self *AclState) teamNetwork() bool {
	for _, repo := range self.Rows().GetRepos() {
		switch repo.GetKind() {
		case protocol.RepoKind_REPO_KIND_DIRECTORY, protocol.RepoKind_REPO_KIND_TEAM_RECORD:
			return true
		}
	}
	return false
}
