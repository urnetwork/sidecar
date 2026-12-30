//go:build !ios_extension && !sidecar_http

// ur admin settings' root half (§7.9's Settings fields; owner decisions 302, 305; QD-204; question
// service-settings-7-9-admin-settings-command): ServiceSettings' mail_strict, record_cost and record_required filed into
// the config head by an Owner's or Admin's device, as the person confirmed it, through this network's config writer, as
// SaveDirectoryServiceSettings files ServiceSettings.directory (directory_admin.go):
//
//	origin   only a person's confirmation, a ur command on /dev/tty or an app's UI, ever files them: MCP, a hook and an
//	         unconfirmed control call are refused before anything is read or signed (D-CORE-13), so record_required in
//	         particular is never set through MCP (owner decision 305)
//	signer   this device is an untagged, standing sidecar of an Owner or Admin at the newest verified state, the rule
//	         every reader holds the head's record to (configHeadRecordSignedByAdmin), checked before signing so a
//	         non-admin's device signs nothing rather than a head that would fork its base
//	head     the head's ServiceSettings as it stands, every other field kept, the asked fields set, signed as a new
//	         SIGNED_SERVICE_SETTINGS and saved through the network's general config writer, which re-reads the head on
//	         a race, or where none runs, as in the stock ur daemon, through its writer for confirmed saves, as ur bridge
//	         block saves, whose EXACT_HEAD push refuses the save if the head moved since it was read, for the person to
//	         run again (QD-1424); a device that runs neither refuses
//	self     self_admit (owner decisions 112, 205) is written as its explicit value too: off, a member outside the
//	         AdminSet no longer lets in their own new device alone, and an Owner's or Admin's device does it
//	         (config_admit.go). It compiles into the rows, so every verifier judges by it from the base that names the
//	         head; a device admitted before stays
//	features auth_features' bits (DESIGN-COMPUTE §16.6; CACL-M11-03) are set beside the head's and never cleared, and
//	         only bits this release and every service serving the network implement, as the current core answer says,
//	         since api refuses a base turning on any other (acl_compute_features_on.go, whose TurnOnAuthFeature files
//	         through here); implicit_tag_owners never, which only ActivateImplicitTagOwners turns on, its reviewed
//	         inventory sealed beside it (acl_implicit_tag_preview.go)
//
// Nothing here creates, derives or unwraps a key: the identity key signs through the writer's Sign.

package sidecar

import (
	"context"
	"errors"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What ur admin settings changes among the Settings fields: a nil field keeps the head's value.
type ServiceSettingsChange struct {
	MailStrict     *bool
	RecordCost     *bool
	RecordRequired *bool
	// Whether the members' Go apps may join the network (CO-201). Off, those that run reach nothing any more.
	GoApps *bool
	// Whether a member's consented device lets in that member's new device alone (owner decision 112).
	SelfAdmit *bool
	// Whether two devices of the network reach each other directly (config_direct_links.go).
	DirectLinks *bool
	// The network's time zone (config_time_zone.go).
	TimeZone *protocol.NetworkTimeZone
	// The zone is for a head that has none, and one that has keeps it.
	givesTimeZone bool
	// Authorization features to turn on (DESIGN-COMPUTE §16.6): set in the head's auth_features beside those it holds,
	// never cleared. 0 changes nothing.
	AuthFeatures AuthFeature
}

// Whether the change sets anything.
func (self *ServiceSettingsChange) empty() bool {
	return self == nil || (self.MailStrict == nil && self.RecordCost == nil && self.RecordRequired == nil && self.GoApps == nil &&
		self.SelfAdmit == nil && self.DirectLinks == nil && self.TimeZone == nil && self.AuthFeatures == 0)
}

// settings with the change's fields set: record_cost as its explicit value, on or off, and auth_features' bits added.
// False where the change leaves them as they are.
func (self *ServiceSettingsChange) apply(settings *protocol.ServiceSettings) bool {
	if !self.applyTimeZone(settings) {
		return false
	}
	settings.AuthFeatures |= uint32(self.AuthFeatures)
	if self.MailStrict != nil {
		settings.MailStrict = *self.MailStrict
	}
	if self.RecordCost != nil {
		settings.RecordCost = protocol.RecordCostMode_RECORD_COST_MODE_OFF
		if *self.RecordCost {
			settings.RecordCost = protocol.RecordCostMode_RECORD_COST_MODE_ON
		}
	}
	if self.RecordRequired != nil {
		settings.RecordRequired = *self.RecordRequired
	}
	if self.GoApps != nil {
		settings.GoApps = protocol.GoAppsMode_GO_APPS_MODE_OFF
		if *self.GoApps {
			settings.GoApps = protocol.GoAppsMode_GO_APPS_MODE_ON
		}
	}
	if self.SelfAdmit != nil {
		settings.SelfAdmit = protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF
		if *self.SelfAdmit {
			settings.SelfAdmit = protocol.SelfAdmitMode_SELF_ADMIT_MODE_ON
		}
	}
	if self.DirectLinks != nil {
		settings.DirectLinks = protocol.DirectLinksMode_DIRECT_LINKS_MODE_OFF
		if *self.DirectLinks {
			settings.DirectLinks = protocol.DirectLinksMode_DIRECT_LINKS_MODE_ON
		}
	}
	return true
}

// Whether sidecarId may sign a ServiceSettings at state, as every reader judges the head's record: an untagged
// sidecar standing at the state's time whose member is an Owner or Admin. ErrServiceSettingsSigner, wrapped, otherwise.
func configServiceSettingsSigner(state *ConfigState, sidecarId Id) error {
	if state == nil {
		return ErrSidecarActNoAuthority
	}
	return configRecordSigner(state, sidecarId, configAdminSigns, ErrServiceSettingsSigner)
}

// The writer the change saves through: ConfigWriter is one.
type configServiceSettingsHeads interface {
	SaveHead(ctx context.Context, edit func(head *ConfigHead) (*ConfigHead, error)) (*bridge.AuthPin, error)
}

var _ configServiceSettingsHeads = (*ConfigWriter)(nil)

// Saves change into the head's ServiceSettings through heads, every other field kept, signed by sign. Answers the
// ServiceSettings as filed.
func configSaveServiceSettings(ctx context.Context, heads configServiceSettingsHeads, sign ConfigSignFunction, change *ServiceSettingsChange) (*protocol.ServiceSettings, error) {
	var filed *protocol.ServiceSettings
	_, err := heads.SaveHead(ctx, func(head *ConfigHead) (*ConfigHead, error) {
		current, _, err := head.ServiceSettings()
		if err != nil {
			return nil, err
		}
		settings := &protocol.ServiceSettings{}
		if current != nil {
			settings = proto.Clone(current).(*protocol.ServiceSettings)
		}
		if !change.apply(settings) {
			filed = settings
			return head, nil
		}
		if err := CheckServiceSettings(settings); err != nil {
			return nil, err
		}
		signed, err := configSignRecord(sign, bridge.SignedType_SIGNED_SERVICE_SETTINGS, settings)
		if err != nil {
			return nil, err
		}
		filed = settings
		return head.WithFile(ConfigHeadServiceSettingsPath, signed)
	})
	if err != nil {
		return nil, err
	}
	return filed, nil
}

// Files the change into the config head, signed by this device: see the file header. Answers the Settings fields as
// filed, which every device honors from the base that names the head.
func (self *Sidecar) SaveServiceSettings(ctx context.Context, change *ServiceSettingsChange, origin SidecarActOrigin) (*ConfigTeamSettings, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	if change.empty() {
		return nil, errors.New("a settings change sets mail_strict, record_cost, record_required, go_apps, self_admit, direct_links, time_zone or an authorization feature")
	}
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok {
		return nil, ErrSidecarActNoAuthority
	}
	state := authority.client.State()
	if state == nil {
		return nil, ErrSidecarActNoAuthority
	}
	identity := self.Identity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	if err := configServiceSettingsSigner(state, identity.SidecarId); err != nil {
		return nil, err
	}
	if change.AuthFeatures&AuthFeatureImplicitTagOwners != 0 {
		return nil, ErrImplicitTagActivationRequired
	}
	if change.AuthFeatures != 0 {
		if err := checkAuthFeaturesFiling(change.AuthFeatures, AuthFeaturesImplemented(), self.authFeatureCore()); err != nil {
			return nil, err
		}
	}
	// the general writer, else the stock daemon's for confirmed saves, which a person's confirmed command may take
	writer := authority.client.ConfirmedWriter()
	if writer == nil {
		return nil, errors.New("no config writer runs for this network on this device")
	}
	filed, err := configSaveServiceSettings(ctx, writer, writer.args.Sign, change)
	if err != nil {
		return nil, err
	}
	return &ConfigTeamSettings{
		Team:           state.teamNetwork(),
		Known:          true,
		MailStrict:     filed.GetMailStrict(),
		RecordCost:     filed.GetRecordCost() != protocol.RecordCostMode_RECORD_COST_MODE_OFF,
		RecordRequired: filed.GetRecordRequired(),
		GoApps:         filed.GetGoApps() != protocol.GoAppsMode_GO_APPS_MODE_OFF,
		DirectLinks:    filed.GetDirectLinks() != protocol.DirectLinksMode_DIRECT_LINKS_MODE_OFF,
	}, nil
}

// The Settings fields as this device honors them now (ConfigState.TeamSettings), for ur admin settings and ur status to
// show and ur install to read: ErrSidecarActNoAuthority before a verified state.
func (self *Sidecar) TeamSettings() (*ConfigTeamSettings, error) {
	state, err := self.configState()
	if err != nil {
		return nil, ErrSidecarActNoAuthority
	}
	return state.TeamSettings(), nil
}

// Whether each member's consented device lets in that member's own new devices alone, as this device's verified rows say
// (ConfigState.SelfAdmit): ErrSidecarActNoAuthority before a verified state.
func (self *Sidecar) SelfAdmit() (bool, error) {
	state, err := self.configState()
	if err != nil {
		return false, ErrSidecarActNoAuthority
	}
	return state.SelfAdmit(), nil
}
