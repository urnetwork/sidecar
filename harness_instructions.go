//go:build !ios_extension && !sidecar_http

// The person's standing instructions (DESIGN-COMPUTE §33.7) live in the
// versioned member vault config. A new run snapshots them into the system
// message it journals, which also supplies the text for replay.

package sidecar

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"
)

const (
	harnessInstructionsKey        = "instructions"
	harnessInstructionsChangedKey = "instructions_changed_at"
	// The renderer puts the skill first and the agent's spec instructions last.
	harnessPersonInstructionsSection = "person_instructions"
)

var (
	// Instructions that are malformed or past the byte limit.
	ErrHarnessInstructionsInvalid = errors.New("invalid standing instructions")
	// The vault, its instructions or its parallel or deadline defaults changed since the editor opened.
	ErrHarnessInstructionsChanged = errors.New("these agent settings changed while you were editing them: look at them again, then save")
)

// The member's current text and the vault to which an edit applies. A zero
// vault id means the sidecar has no member vault to read.
type HarnessInstructions struct {
	ChangedAt    time.Time `json:"changed_at,omitzero"`
	mentors      *harnessMentorSettings
	tuned        map[string]*HarnessTunedRow
	Parallel     *HarnessParallelDefaults `json:"parallel,omitempty"`
	Deadline     *HarnessDeadlineDefaults `json:"deadline,omitempty"`
	Text         string                   `json:"text"`
	VaultId      Id                       `json:"vault"`
	MaxByteCount int                      `json:"max_byte_count"`
	// The other text a device that counts no longer wrote, which no run is given, until the person says which they want.
	Unconfirmed *MemberHarnessConfigUnconfirmed `json:"unconfirmed,omitempty"`
}

// The byte limit settings sets (§33.7's 8 KiB by default). An unset limit takes the default.
func harnessInstructionsMaxByteCount(settings *ModelsKeySettings) int {
	if settings == nil || settings.InstructionsMaxByteCount <= 0 {
		return DefaultModelsKeySettings().InstructionsMaxByteCount
	}
	return settings.InstructionsMaxByteCount
}

// The read stays on one verified member replica, config state and EVS client.
type harnessInstructionsReadBinding struct {
	ctx       context.Context
	cancel    context.CancelFunc
	sidecarId Id
	state     *ConfigState
	evs       *EvsClient
	check     func(checkRights func() error) error
}

// Reads the current text on a member's device, including on a read-only device.
// A missing key or vault supplies empty instructions. A vault read must still
// belong to the same active owner and authority when it returns. The network's
// config moves on with every statement any of its devices posts, this one's own
// included, so a read it moved under starts over, whole, under the new one.
// An agents' enclave, a tagged sidecar with no member store, goes by its
// sponsor's config as its daemon verified it (DESIGN-COMPUTE §11.4), as its
// models key does: without it no agent there had the person's instructions,
// deadline defaults or mentor.
func (self *Sidecar) HarnessInstructions(ctx context.Context) (*HarnessInstructions, error) {
	return self.harnessInstructions(ctx, false)
}

// The instructions for an agent that starts on this device: the ones that HarnessInstructions reads, or where the store doesn't answer
// the ones that this device last read (models_member_held.go).
func (self *Sidecar) harnessStartInstructions(ctx context.Context) (*HarnessInstructions, error) {
	return self.harnessInstructions(ctx, true)
}

// Reads the member's instructions, from a held copy when orHeld allows it and the store doesn't answer.
func (self *Sidecar) harnessInstructions(ctx context.Context, orHeld bool) (*HarnessInstructions, error) {
	if source := self.enclaveInferenceSponsor(); source != nil {
		config, err := source.sponsorConfig(ctx)
		if err != nil {
			return nil, err
		}
		return harnessInstructionsFromConfig(config, harnessInstructionsMaxByteCount(self.settings.ModelsKey))
	}
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	for attempt := 1; ; attempt += 1 {
		place, defaults, err := store.place()
		if err != nil {
			return nil, err
		}
		maxByteCount := harnessInstructionsMaxByteCount(self.settings.ModelsKey)
		if defaults != nil {
			return harnessInstructionsFromConfig(defaults, maxByteCount)
		}
		read := func(ctx context.Context) (*MemberHarnessConfigRead, error) {
			return self.readHarnessMemberFile(ctx, store, place, MemberHarnessConfigPath, false)
		}
		var config *MemberHarnessConfigRead
		if orHeld {
			config, err = store.readOrHeld(ctx, place, false, read)
		} else {
			config, err = read(ctx)
		}
		if err == nil {
			return harnessInstructionsFromConfig(config, maxByteCount)
		}
		if !store.startsOver(ctx, place, attempt) {
			return nil, err
		}
	}
}

// Both standing instruction sources use the same verified owner, ACL,
// active sidecar and member vault before and after the EVS read. An optional file is one a run goes on without where
// the store has not answered in time (MemberHarnessConfig.readKeptFileAt).
func (self *Sidecar) readHarnessMemberFile(ctx context.Context, store *MemberHarnessConfig, place *memberHarnessConfigPlace, path string, optional bool) (*MemberHarnessConfigRead, error) {
	return self.readBoundHarnessMemberFile(ctx, place, func(ctx context.Context) (*MemberHarnessConfigRead, error) {
		return store.readKeptFileAt(ctx, place, path, optional)
	})
}

// The same for the file as it stands in the vault below a version, 0 for the newest, and never as it was last read: see
// MemberHarnessConfig.readFileBelow.
func (self *Sidecar) readHarnessMemberFileBelow(ctx context.Context, store *MemberHarnessConfig, place *memberHarnessConfigPlace, path string, below uint64) (*MemberHarnessConfigRead, error) {
	return self.readBoundHarnessMemberFile(ctx, place, func(ctx context.Context) (*MemberHarnessConfigRead, error) {
		return store.readFileBelow(ctx, place, path, below)
	})
}

// One read of a file in the member's vault, under the binding that readHarnessMemberFile names.
func (self *Sidecar) readBoundHarnessMemberFile(ctx context.Context, place *memberHarnessConfigPlace, read func(ctx context.Context) (*MemberHarnessConfigRead, error)) (*MemberHarnessConfigRead, error) {
	binding, err := self.harnessInstructionsReadBinding(ctx)
	if err != nil {
		return nil, err
	}
	defer binding.cancel()
	acl := harnessInstructionsReadAcl(binding, place)
	if acl == nil {
		return nil, ErrHarnessConfigUnavailable
	}
	checkRights := func() error {
		if !acl.EvsAccess(AclSidecarSubject(place.sidecarId), place.vaultId, AclTokenAudienceEvs, self.clock.Now()).Rights.Has(AclEvsRead) {
			return ErrHarnessConfigUnavailable
		}
		return nil
	}
	if err := binding.check(checkRights); err != nil {
		return nil, err
	}
	config, readErr := read(binding.ctx)
	if err := binding.check(checkRights); err != nil {
		return nil, err
	}
	return config, readErr
}

// Matches the read to the bound device and its member's exact vault. The
// returned ACL judges the reader independently of historical config writers.
func harnessInstructionsReadAcl(binding *harnessInstructionsReadBinding, place *memberHarnessConfigPlace) *AclState {
	if place.sidecarId != binding.sidecarId {
		return nil
	}
	authority, ok := place.authority.(*memberHarnessConfigStateAuthority)
	vault, hasVault := place.vault.(*EvsRepo)
	if !ok || authority.state != binding.state || !hasVault || vault.Client() != binding.evs || vault.RepoId() != place.vaultId {
		return nil
	}
	memberId, member := authority.auth.Member(place.sidecarId)
	if !member || memberId != place.memberId {
		return nil
	}
	if vaultId, held := authority.Vault(memberId); !held || vaultId != place.vaultId {
		return nil
	}
	return authority.acl
}

// Cancels blocking vault I/O when the owner ends, or the scope's lifetime (an app's replica, the daemon's follower)
// or follower standing changes.
func (self *Sidecar) harnessInstructionsContext(ctx context.Context, lifetime context.Context,
	instanceChanged, followerChanged <-chan struct{}) (context.Context, context.CancelFunc) {
	operationCtx, cancel := context.WithCancel(ctx)
	go func() {
		select {
		case <-instanceChanged:
		case <-followerChanged:
		case <-lifetime.Done():
		case <-self.ctx.Done():
		case <-operationCtx.Done():
		}
		cancel()
	}()
	return operationCtx, cancel
}

// Checks the instruction text from one version of the member config.
func harnessInstructionsFromConfig(config *MemberHarnessConfigRead, maxByteCount int) (*HarnessInstructions, error) {
	text, err := harnessInstructionsText(config, maxByteCount)
	if err != nil {
		return nil, err
	}
	var changed time.Time
	if raw, ok := config.Key(harnessInstructionsChangedKey); ok {
		if jsonv2.Unmarshal(raw, &changed) != nil {
			changed = time.Time{}
		}
	}
	defaults, err := harnessDeadlineDefaultsFromConfig(config)
	if err != nil {
		return nil, err
	}
	parallel, err := harnessParallelDefaultsFromConfig(config)
	if err != nil {
		return nil, err
	}
	return &HarnessInstructions{ChangedAt: changed, Parallel: parallel, Deadline: defaults, mentors: harnessMentorFromConfig(config), tuned: harnessTunedFromConfig(config), Text: text, VaultId: config.VaultId, MaxByteCount: maxByteCount,
		Unconfirmed: config.unconfirmed(harnessInstructionsKey)}, nil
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

// Standing instructions are available to Harnesses backed by a member vault.
type harnessInstructionsNetwork interface {
	HarnessInstructions(ctx context.Context) (*HarnessInstructions, error)
}

// Reads the member's instructions through the network's existing config store, for a run that starts. Where a device of
// the person is still making their vault, as this one is right after they were let in, they are read once it is finished
// (record_vault_unfinished.go).
func (self *harnessSidecarNetwork) HarnessInstructions(ctx context.Context) (*HarnessInstructions, error) {
	instructions, err := self.keyedInstructions(ctx)
	if err == nil || !recordVaultInTheMaking(err) {
		return instructions, err
	}
	if waitErr := self.sidecar.awaitVaultFinished(ctx); waitErr != nil {
		return nil, fmt.Errorf("%w: %w", waitErr, err)
	}
	return self.keyedInstructions(ctx)
}

// The instructions as they stand. The first chat on a device let into its network a moment ago waits for the first key of
// its member's vault (evs_first_key.go).
func (self *harnessSidecarNetwork) keyedInstructions(ctx context.Context) (*HarnessInstructions, error) {
	waits, err := self.sidecar.awaitMemberVaultKey(ctx)
	if err != nil {
		return nil, err
	}
	instructions, err := self.sidecar.harnessStartInstructions(ctx)
	if err != nil && waits && gkmKeyOnItsWay(err) {
		return nil, fmt.Errorf("%w: %w", ErrEvsFirstKeyWaits, err)
	}
	return instructions, err
}

// Waits for the first key of this device's member's vault. True where none came in EvsSettings.FirstKeyTimeout. With no
// vault to read there is nothing to wait for, and the read that follows says why.
func (self *Sidecar) awaitMemberVaultKey(ctx context.Context) (bool, error) {
	client := self.EvsClient()
	if client == nil || self.enclaveInferenceSponsor() != nil {
		return false, nil
	}
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return false, nil
	}
	place, _, err := store.place()
	if err != nil || place == nil {
		return false, nil
	}
	return client.awaitFirstKey(ctx, place.vaultId, client.clock, client.settings.FirstKeyTimeout)
}

// Takes one snapshot at the start of a new run. A standalone Harness with no
// member network has no standing instructions.
func (self *Harness) standingInstructions(ctx context.Context) (string, error) {
	snapshot, err := self.runInstructions(ctx)
	if err != nil {
		return "", err
	}
	return snapshot.Text, nil
}

// Reads preferences from the same binding as the standing instructions.
func (self *Harness) runInstructions(ctx context.Context) (*HarnessInstructions, error) {
	source, ok := self.network.(harnessInstructionsNetwork)
	if !ok {
		return &HarnessInstructions{}, nil
	}
	instructions, err := source.HarnessInstructions(ctx)
	if err != nil {
		return nil, fmt.Errorf("could not read standing instructions: %w", err)
	}
	return instructions, nil
}
