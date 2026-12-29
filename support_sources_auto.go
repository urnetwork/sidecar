//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// The person's grants of automatic reports in their harness config (support_auto.go): harness/config.json's
// support_auto, a key of its own beside support, so a device that changes either leaves the other as it is.
const supportAutoConfigKey = "support_auto"

// support_auto's value.
type supportAutoConfig struct {
	Grants []*SupportAutoGrant `json:"grants"`
}

// Reads and writes the person's grants where every device of theirs reads them, their harness config in their vault, as
// memberSupportPersonSource does their support key: each change one signed version of the file, made on their confirmed
// act on an approval-capable device. A sidecar with no vault to read holds none and takes none, and an agents' enclave,
// which reads its person's config for their other settings, takes no grant from it (DESIGN-COMPUTE §28.6).
type memberSupportAutoSource struct {
	sidecar *Sidecar
}

var _ SupportAutoSource = (*memberSupportAutoSource)(nil)

// See SupportAutoSource: the vault's answer or an error, never the file as this device last held it, so a grant ended on
// another device lets nothing more go from here.
func (self *memberSupportAutoSource) SupportAutoGrants(ctx context.Context) ([]*SupportAutoGrant, error) {
	if self.sidecar.enclaveInferenceSponsor() != nil {
		return nil, nil
	}
	config, err := self.sidecar.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	read, err := config.Read(ctx)
	if err != nil {
		return nil, err
	}
	return supportAutoGrantsOf(read)
}

// See SupportAutoSource. The caller holds the person's confirmation: the app's own settings or /dev/tty.
func (self *memberSupportAutoSource) ChangeSupportAutoGrants(ctx context.Context, change func(grants []*SupportAutoGrant) []*SupportAutoGrant) error {
	config, err := self.sidecar.MemberHarnessConfig()
	if err != nil {
		return err
	}
	return changeSupportAutoGrants(ctx, config, change)
}

// See SupportAutoSource.
func (self *memberSupportAutoSource) SupportAgentRefKey(ctx context.Context) (*SupportAgentRefKey, error) {
	client := self.sidecar.EvsClient()
	if client == nil {
		return nil, fmt.Errorf("%w: no verified network yet", ErrSupportAgentRefKey)
	}
	return client.SupportAgentRefKey(ctx)
}

// See SupportAutoSource: the registration this device holds under name, none drawn for a name it never registered.
func (self *memberSupportAutoSource) SupportAutoAgent(name string) (Id, error) {
	agentId, err := self.sidecar.resolveAgentId(name, false)
	if err != nil {
		return Id{}, fmt.Errorf("%w: %w", ErrSupportAutoAgent, err)
	}
	return agentId, nil
}

// See SupportAutoSource: AgentRevoke's tombstone in keychain.ur, an error while that cannot be read.
func (self *memberSupportAutoSource) SupportAutoAgentRevoked(agentId Id) (bool, error) {
	return self.sidecar.agentRevoked(agentId)
}

// See SupportAutoSource.
func (self *memberSupportAutoSource) SupportAutoSelf() (Id, error) {
	identity := self.sidecar.Identity()
	if identity == nil || identity.SidecarId == (Id{}) {
		return Id{}, ErrSupportUnavailable
	}
	return identity.SidecarId, nil
}

// Changes the grants config holds by the person's confirmed act, change called again where another write landed first. In a
// browser a grant that wasn't held takes the person's key, and ending one takes none.
func changeSupportAutoGrants(ctx context.Context, config *MemberHarnessConfig, change func(grants []*SupportAutoGrant) []*SupportAutoGrant) error {
	var given []*SupportAutoGrant
	saving := &harnessSaving{save: HarnessSaveSupport, needed: func(*MemberHarnessConfigRead) bool { return len(given) != 0 }}
	_, err := config.Update(ctx, (&MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}).of(saving), func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		// a value that does not read holds no grant, and the person's change writes over it
		held, _ := supportAutoGrantsOf(read)
		grants := change(held)
		given = slices.DeleteFunc(slices.Clone(grants), func(grant *SupportAutoGrant) bool {
			return slices.ContainsFunc(held, grant.same)
		})
		content, err := json.Marshal(given)
		if err != nil {
			return nil, err
		}
		if len(given) != 0 && len(saving.content) != 0 && !bytes.Equal(saving.content, content) {
			// not what the person was asked about
			return nil, fmt.Errorf("%w: the grant changed while it was saved", ErrHarnessConfigRefused)
		}
		if len(given) != 0 {
			saving.content, saving.facts = content, supportAutoFacts(given)
		}
		edit, err := supportAutoEdit(grants)
		if err != nil {
			return nil, err
		}
		return []*MemberHarnessConfigEdit{edit}, nil
	})
	if errors.Is(err, ErrHarnessConfigNoVault) {
		return fmt.Errorf("%w: %w", ErrSupportAutoUnavailable, err)
	}
	return err
}

// Whether other gives the same reports for the same time.
func (self *SupportAutoGrant) same(other *SupportAutoGrant) bool {
	return self != nil && other != nil && self.Agent == other.Agent && self.GrantedSeconds == other.GrantedSeconds && self.ExpiresSeconds == other.ExpiresSeconds &&
		(self.AgentId == nil) == (other.AgentId == nil) && (self.AgentId == nil || *self.AgentId == *other.AgentId)
}

// Whose failures go to support by themselves with each of grants, and until when.
func supportAutoFacts(grants []*SupportAutoGrant) []*ApprovalLine {
	return harnessSaveFact(func(facts *harnessSaveFacts) {
		for _, grant := range grants {
			facts.part(HarnessSaveWordSupportReports, "failure reports go to support by themselves")
			if grant.AgentId != nil {
				facts.agent(grant.Agent)
			}
			facts.until(1000 * grant.ExpiresSeconds)
		}
	})
}

// The grants read holds, none where it holds no support_auto. A value of another shape is an error, which lets nothing
// go.
func supportAutoGrantsOf(read *MemberHarnessConfigRead) ([]*SupportAutoGrant, error) {
	value, held := read.Key(supportAutoConfigKey)
	if !held {
		return nil, nil
	}
	config := &supportAutoConfig{}
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(config); err != nil {
		return nil, fmt.Errorf("the harness config's %s key: %w", supportAutoConfigKey, err)
	}
	if slices.Contains(config.Grants, nil) {
		return nil, fmt.Errorf("the harness config's %s key: a grant that is null", supportAutoConfigKey)
	}
	return config.Grants, nil
}

// The edit that leaves grants in the config.
func supportAutoEdit(grants []*SupportAutoGrant) (*MemberHarnessConfigEdit, error) {
	if grants == nil {
		grants = []*SupportAutoGrant{}
	}
	value, err := json.Marshal(&supportAutoConfig{Grants: grants})
	if err != nil {
		return nil, err
	}
	return &MemberHarnessConfigEdit{Path: []string{supportAutoConfigKey}, Value: value}, nil
}

// The edit that ends every agent's own grant read holds, nil where it holds none, as a value that does not read holds
// none.
func supportAutoAgentsEndedEdit(read *MemberHarnessConfigRead) (*MemberHarnessConfigEdit, error) {
	grants, _ := supportAutoGrantsOf(read)
	kept := slices.DeleteFunc(slices.Clone(grants), func(grant *SupportAutoGrant) bool { return grant.AgentId != nil })
	if len(kept) == len(grants) {
		return nil, nil
	}
	return supportAutoEdit(kept)
}
