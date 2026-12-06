//go:build !ios_extension && !sidecar_http

// The person's standing instructions (DESIGN-COMPUTE §33.7) live in the
// versioned member vault config. A new run snapshots them into the system
// message it journals, which also supplies the text for replay.

package sidecar

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"unicode/utf8"
)

const (
	harnessInstructionsKey = "instructions"
	// The renderer puts the skill first and the agent's spec instructions last.
	harnessPersonInstructionsSection = "person_instructions"
	// §33.7's format boundary, even where a device sets a smaller input limit.
	harnessInstructionsFormatMaxByteCount = 8 * 1024
)

var (
	// Instructions that are malformed or past the byte limit.
	ErrHarnessInstructionsInvalid = errors.New("invalid standing instructions")
	// The vault or its instructions changed since the editor opened.
	ErrHarnessInstructionsChanged = errors.New("standing instructions changed while you were editing them")
)

// The member's current text and the vault to which an edit applies. A zero
// vault id means the sidecar has no member vault to read.
type HarnessInstructions struct {
	Text         string `json:"text"`
	VaultId      Id     `json:"vault"`
	MaxByteCount int    `json:"max_byte_count"`
}

// The device can narrow the format limit. An unset limit takes the default.
func harnessInstructionsMaxByteCount(settings *ModelsKeySettings) int {
	if settings == nil || settings.InstructionsMaxByteCount <= 0 {
		return harnessInstructionsFormatMaxByteCount
	}
	return min(settings.InstructionsMaxByteCount, harnessInstructionsFormatMaxByteCount)
}

// The current standing instructions on this Sidecar's member vault. An absent
// key reads as empty, and an unreadable version never supplies system text.
func (self *Sidecar) HarnessInstructions(ctx context.Context) (*HarnessInstructions, error) {
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	return readHarnessInstructions(ctx, store, harnessInstructionsMaxByteCount(self.settings.ModelsKey))
}

// Loads and checks the member's current instruction text.
func readHarnessInstructions(ctx context.Context, store *MemberHarnessConfig, maxByteCount int) (*HarnessInstructions, error) {
	config, err := store.Read(ctx)
	if err != nil {
		return nil, err
	}
	text, err := harnessInstructionsText(config, maxByteCount)
	if err != nil {
		return nil, err
	}
	return &HarnessInstructions{Text: text, VaultId: config.VaultId, MaxByteCount: maxByteCount}, nil
}

// Reads exactly one UTF-8 string. Strict decoding refuses lone surrogate escapes
// without silently substituting U+FFFD for text the person did not enter.
func harnessInstructionsText(config *MemberHarnessConfigRead, maxByteCount int) (string, error) {
	if config.Source == MemberHarnessConfigSourceUnreadable {
		return "", ErrHarnessConfigUnreadable
	}
	raw, ok := config.Key(harnessInstructionsKey)
	if !ok {
		return "", nil
	}
	var text *string
	if err := jsonv2.Unmarshal(raw, &text); err != nil || text == nil {
		return "", fmt.Errorf("%w: expected a UTF-8 string", ErrHarnessInstructionsInvalid)
	}
	if err := checkHarnessInstructionsText(*text, maxByteCount); err != nil {
		return "", err
	}
	return *text, nil
}

// Validates the text as supplied, including line endings and whitespace.
func checkHarnessInstructionsText(text string, maxByteCount int) error {
	if !utf8.ValidString(text) {
		return fmt.Errorf("%w: expected UTF-8", ErrHarnessInstructionsInvalid)
	}
	if maxByteCount < len(text) {
		return fmt.Errorf("%w: limit is %d bytes", ErrHarnessInstructionsInvalid, maxByteCount)
	}
	return nil
}

// Saves a person-confirmed edit if the same vault still holds the editor's
// starting text. Empty text clears the key.
func (self *Sidecar) SetHarnessInstructions(ctx context.Context, args *MemberHarnessConfigUpdateArgs, vaultId Id, before, text string) error {
	if err := checkHarnessConfigConfirmation(args); err != nil {
		return err
	}
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return err
	}
	return setHarnessInstructions(ctx, store, harnessInstructionsMaxByteCount(self.settings.ModelsKey), args, vaultId, before, text)
}

// Compares the instruction key on every retry, so unrelated edits can land
// during an open editor without the editor losing anybody's changes.
func setHarnessInstructions(ctx context.Context, store *MemberHarnessConfig, maxByteCount int, args *MemberHarnessConfigUpdateArgs, vaultId Id, before, text string) error {
	if err := checkHarnessInstructionsText(text, maxByteCount); err != nil {
		return err
	}
	_, err := store.Update(ctx, args, func(config *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		if config.VaultId != vaultId {
			return nil, ErrHarnessInstructionsChanged
		}
		current, err := harnessInstructionsText(config, maxByteCount)
		if err != nil {
			return nil, err
		}
		if current != before {
			return nil, ErrHarnessInstructionsChanged
		}
		if current == text {
			return nil, nil
		}
		edit := &MemberHarnessConfigEdit{Path: []string{harnessInstructionsKey}}
		if text != "" {
			edit.Value, err = json.Marshal(text)
			if err != nil {
				return nil, err
			}
		}
		return []*MemberHarnessConfigEdit{edit}, nil
	})
	return err
}

// Standing instructions are available to Harnesses backed by a member vault.
type harnessInstructionsNetwork interface {
	HarnessInstructions(ctx context.Context) (*HarnessInstructions, error)
}

// Reads the member's instructions through the network's existing config store.
func (self *harnessSidecarNetwork) HarnessInstructions(ctx context.Context) (*HarnessInstructions, error) {
	return self.sidecar.HarnessInstructions(ctx)
}

// Takes one snapshot at the start of a new run. A standalone Harness with no
// member network has no standing instructions.
func (self *Harness) standingInstructions(ctx context.Context) (string, error) {
	source, ok := self.network.(harnessInstructionsNetwork)
	if !ok {
		return "", nil
	}
	instructions, err := source.HarnessInstructions(ctx)
	if err != nil {
		return "", fmt.Errorf("could not read standing instructions: %w", err)
	}
	return instructions.Text, nil
}
