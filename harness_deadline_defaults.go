//go:build !ios_extension && !sidecar_http

// The three Settings › Agents defaults are read at admission, alongside the
// person's instructions. No model, child or remote launch may replace them.
package sidecar

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"math"
	"time"
)

const harnessDeadlineDefaultsKey = "deadline_defaults"

var errHarnessDeadlineDefaults = errors.New("invalid deadline defaults")

// Complete personal settings in minutes. A missing key inherits the
// configured defaults. A malformed key cannot enlarge a previous cap.
type HarnessDeadlineDefaults struct {
	DefaultMinutes     int64 `json:"default_minutes"`
	ProposalCapMinutes int64 `json:"proposal_cap_minutes"`
	NotifyFirstPass    bool  `json:"notify_first_pass"`
}

// Durations must survive conversion to nanoseconds without rounding or overflow.
func (self HarnessDeadlineDefaults) valid() bool {
	const limit = math.MaxInt64 / int64(time.Minute)
	return self.DefaultMinutes > 0 && self.DefaultMinutes <= limit && self.ProposalCapMinutes > 0 && self.ProposalCapMinutes <= limit
}

// All settings travel together, including a deliberate opt-out.
func (self *HarnessDeadlineDefaults) UnmarshalJSON(data []byte) error {
	var row struct {
		DefaultMinutes     int64 `json:"default_minutes"`
		ProposalCapMinutes int64 `json:"proposal_cap_minutes"`
		NotifyFirstPass    *bool `json:"notify_first_pass"`
	}
	if err := jsonv2.Unmarshal(data, &row, jsonv2.RejectUnknownMembers(true)); err != nil || row.NotifyFirstPass == nil {
		return errHarnessDeadlineDefaults
	}
	value := HarnessDeadlineDefaults{DefaultMinutes: row.DefaultMinutes, ProposalCapMinutes: row.ProposalCapMinutes, NotifyFirstPass: *row.NotifyFirstPass}
	if !value.valid() {
		return errHarnessDeadlineDefaults
	}
	*self = value
	return nil
}

// Take only the verified member snapshot for the admitted vault.
func harnessDeadlineDefaultsFromConfig(read *MemberHarnessConfigRead) (*HarnessDeadlineDefaults, error) {
	if read.Source == MemberHarnessConfigSourceUnreadable {
		return nil, ErrHarnessConfigUnavailable
	}
	if data, ok := read.Key(harnessDeadlineDefaultsKey); ok {
		var value HarnessDeadlineDefaults
		if err := json.Unmarshal(data, &value); err != nil {
			return nil, err
		}
		return &value, nil
	}
	settings := DefaultHarnessSettings().Deadline
	return &HarnessDeadlineDefaults{
		DefaultMinutes: int64(settings.Default / time.Minute), ProposalCapMinutes: int64(settings.ProposalCap / time.Minute),
		NotifyFirstPass: settings.NotifyFirstPass,
	}, nil
}

// Recheck the original displayed choices on every EVS contention retry.
// Changes to unrelated keys in the file survive.
func harnessDeadlineDefaultsChange(vault Id, before, next HarnessDeadlineDefaults) (MemberHarnessConfigChange, error) {
	if vault == (Id{}) || !before.valid() || !next.valid() {
		return nil, errHarnessDeadlineDefaults
	}
	data, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	return func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		if read.VaultId != vault {
			return nil, ErrHarnessInstructionsChanged
		}
		current, err := harnessDeadlineDefaultsFromConfig(read)
		if err != nil {
			return nil, err
		}
		if *current != before {
			return nil, ErrHarnessInstructionsChanged
		}
		if *current == next && read.unconfirmed(harnessDeadlineDefaultsKey) == nil {
			return nil, nil
		}
		return []*MemberHarnessConfigEdit{{Path: []string{harnessDeadlineDefaultsKey}, Value: data}}, nil
	}, nil
}

// A run holds an immutable copy of the defaults, never an alias into an editor.
func (self *harnessAgent) deadlineSettings() HarnessDeadlineSettings {
	settings := self.harness.settings.Deadline
	defaults := self.deadlineDefaults
	if defaults.valid() {
		settings.Default = time.Duration(defaults.DefaultMinutes) * time.Minute
		settings.ProposalCap = time.Duration(defaults.ProposalCapMinutes) * time.Minute
		settings.NotifyFirstPass = defaults.NotifyFirstPass
	}
	return settings
}
