//go:build !ios_extension && !sidecar_http

// Personal choices for slow first tokens and busy attached sessions
// (DESIGN-UI T34). Both names are wire values, including new_session.
package sidecar

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
)

const harnessParallelDefaultsKey = "parallel_defaults"

var errHarnessParallelDefaults = errors.New("invalid parallel defaults")

// The two personal defaults apply only when the sender omitted that
// choice. A sender who explicitly chose Auto keeps Auto.
type HarnessParallelDefaults struct {
	Hedge    HarnessHedge    `json:"hedge"`
	WhenBusy HarnessWhenBusy `json:"when_busy"`
}

// Reject missing or terminal-only spellings in the signed member file.
func (self HarnessParallelDefaults) valid() bool {
	switch self.Hedge {
	case HarnessHedgeOn, HarnessHedgeOff, HarnessHedgeAuto:
	default:
		return false
	}
	switch self.WhenBusy {
	case HarnessWhenBusyAuto, HarnessWhenBusyQueue, HarnessWhenBusyNew:
		return true
	}
	return false
}

// Require both choices and unambiguous keys even on the SDK path.
func (self *HarnessParallelDefaults) UnmarshalJSON(data []byte) error {
	type fields HarnessParallelDefaults
	var value fields
	if err := jsonv2.Unmarshal(data, &value, jsonv2.RejectUnknownMembers(true)); err != nil || !HarnessParallelDefaults(value).valid() {
		return errHarnessParallelDefaults
	}
	*self = HarnessParallelDefaults(value)
	return nil
}

// Read only the verified member configuration. A missing key takes the
// two default Auto policies. An unreadable version never resets a choice.
func harnessParallelDefaultsFromConfig(read *MemberHarnessConfigRead) (*HarnessParallelDefaults, error) {
	if read.Source == MemberHarnessConfigSourceUnreadable {
		return nil, ErrHarnessConfigUnavailable
	}
	defaults := &HarnessParallelDefaults{Hedge: HarnessHedgeAuto, WhenBusy: HarnessWhenBusyAuto}
	if data, ok := read.Key(harnessParallelDefaultsKey); ok {
		if err := json.Unmarshal(data, defaults); err != nil {
			return nil, err
		}
	}
	return defaults, nil
}

// Preserve all unrelated fields and check the member and both original
// choices again on every retry, including after concurrent text edits.
func harnessParallelDefaultsChange(vault Id, before, next HarnessParallelDefaults) (MemberHarnessConfigChange, error) {
	if vault == (Id{}) || !before.valid() || !next.valid() {
		return nil, errHarnessParallelDefaults
	}
	data, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	return func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		if read.VaultId != vault {
			return nil, ErrHarnessInstructionsChanged
		}
		current, err := harnessParallelDefaultsFromConfig(read)
		if err != nil {
			return nil, err
		}
		if *current != before {
			return nil, ErrHarnessInstructionsChanged
		}
		if *current == next {
			return nil, nil
		}
		return []*MemberHarnessConfigEdit{{Path: []string{harnessParallelDefaultsKey}, Value: data}}, nil
	}, nil
}

// Resolve the sender's explicit wire choice before offering a session.
// Session admission still checks the requested work and device limits.
func (self *HarnessInstructions) SessionChoice(choice HarnessWhenBusy) (HarnessWhenBusy, error) {
	if choice == "" {
		if self == nil || self.Parallel == nil {
			return HarnessWhenBusyAuto, nil
		}
		if !self.Parallel.valid() {
			return "", errHarnessParallelDefaults
		}
		choice = self.Parallel.WhenBusy
	}
	switch choice {
	case HarnessWhenBusyAuto, HarnessWhenBusyQueue, HarnessWhenBusyNew:
		return choice, nil
	}
	return "", ErrHarnessBusyChoice
}

// Copy a missing setting into the run's own spec without modifying an
// input shared with a second agent, launch, saved program or subscriber.
func (self *HarnessInstructions) withHedge(spec *HarnessAgentSpec) (*HarnessAgentSpec, error) {
	if self.Parallel == nil {
		return spec, nil
	}
	if !self.Parallel.valid() {
		return nil, errHarnessParallelDefaults
	}
	if spec.Hedge != "" {
		return spec, nil
	}
	copy := *spec
	copy.Hedge = self.Parallel.Hedge
	return &copy, nil
}
