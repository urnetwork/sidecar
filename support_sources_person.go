//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

// The person's support key in their harness config (§28.6): harness/config.json's support.
const supportPersonConfigKey = "support"

// Reads and writes the person's support key where every device and agents' enclave of theirs reads it: their harness
// config in their vault, whose only door is MemberHarnessConfig (models_member_config.go). A sidecar with no vault to
// read, as a tagged one, and one that has verified no network yet, takes no change and goes by the defaults.
type memberSupportPersonSource struct {
	sidecar *Sidecar
}

var _ SupportPersonSource = (*memberSupportPersonSource)(nil)

// See SupportPersonSource.
func (self *memberSupportPersonSource) SupportPerson(ctx context.Context) (*SupportPersonKey, error) {
	read, err := self.read(ctx)
	if err != nil {
		return nil, err
	}
	value, held := read.Key(supportPersonConfigKey)
	if !held {
		return nil, nil
	}
	return parseSupportPersonKey(value)
}

// The person's config: this member's, or on an agents' enclave its sponsor's, as the models key is read there.
func (self *memberSupportPersonSource) read(ctx context.Context) (*MemberHarnessConfigRead, error) {
	if source := self.sidecar.enclaveInferenceSponsor(); source != nil {
		return source.sponsorConfig(ctx)
	}
	config, err := self.sidecar.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	return config.ReadKept(ctx)
}

// See SupportPersonSource. The caller holds the person's confirmation: the app's own settings or /dev/tty (§28.6). A
// vault that cannot take the change now is an error, as for any other key of the config: kept here alone, the change
// would hold on none of their other devices, and the next read of the vault would undo it.
func (self *memberSupportPersonSource) SetSupportPerson(ctx context.Context, change *SupportPersonChange) (*SupportPersonKey, error) {
	config, err := self.sidecar.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	return changeSupportPersonKey(ctx, config, change)
}

// Whether the change waits for the person's confirmation, as each save in a browser does.
func (self *memberSupportPersonSource) asksPerson() bool {
	return self.sidecar.asksInBrowser()
}

// Makes the person's change to their support key in config by their confirmed act, on the key of the version it is
// written over: a switch they did not name stays as any device of theirs last set it. Answers the key as written.
func changeSupportPersonKey(ctx context.Context, config *MemberHarnessConfig, change *SupportPersonChange) (*SupportPersonKey, error) {
	content, err := json.Marshal(change)
	if err != nil {
		return nil, err
	}
	saving := &harnessSaving{save: HarnessSaveSettings, content: append([]byte(supportPersonConfigKey+":"), content...), facts: harnessSaveFact(func(facts *harnessSaveFacts) {
		for _, named := range []struct {
			name string
			on   *bool
		}{{name: supportPersonConfigKey + ".agents", on: change.Agents}, {name: supportPersonConfigKey + ".agent_logs", on: change.AgentLogs}} {
			if named.on != nil {
				facts.setTo(named.name, strconv.AppendBool(nil, *named.on))
			}
		}
	})}
	written := &SupportPersonKey{}
	_, err = config.Update(ctx, (&MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}).of(saving), func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		held := &SupportPersonKey{Agents: true, AgentLogs: true}
		if value, ok := read.Key(supportPersonConfigKey); ok {
			parsed, err := parseSupportPersonKey(value)
			switch {
			case err == nil:
				held = parsed
			case change.Agents == nil || change.AgentLogs == nil:
				// what the switch they did not name stands at is unknown, and neither value is theirs
				return nil, fmt.Errorf("%w: set both switches to write it anew", err)
			}
		}
		key := change.applyTo(*held)
		value, err := json.Marshal(key)
		if err != nil {
			return nil, err
		}
		written = key
		edits := []*MemberHarnessConfigEdit{{Path: []string{supportPersonConfigKey}, Value: value}}
		if !key.Agents {
			// off for the agents ends each agent's own grant of automatic reports, in the same write
			edit, err := supportAutoAgentsEndedEdit(read)
			if err != nil {
				return nil, err
			}
			if edit != nil {
				edits = append(edits, edit)
			}
		}
		return edits, nil
	})
	if err != nil {
		return nil, err
	}
	return written, nil
}

// The key of value, each switch it leaves out on, as §28.6's default is. A value of another shape is an error.
func parseSupportPersonKey(value []byte) (*SupportPersonKey, error) {
	key := &SupportPersonKey{Agents: true, AgentLogs: true}
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&key); err != nil {
		return nil, fmt.Errorf("the harness config's support key: %w", err)
	}
	if key == nil {
		return nil, errors.New("the harness config's support key is null")
	}
	return key, nil
}
