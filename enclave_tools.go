//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Only native callers with a current run can enter this device's
// tools. The network, member and vault all come from local authority.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
)

// A session is bound by the native loop or authenticated process
// adapter. It confers no person, admission or approval authority.
type EnclaveTools struct {
	pending    *EnclaveToolPending
	core       *Sidecar
	store      *EnclaveSettingsStore
	place      *enclaveSettingsPlace
	scope      *MemberTeamScope
	run, agent Id
	// What a create would save the asking agent's plan, in the agent's words.
	proposal string
	live     func(context.Context) bool
	taint    func(context.Context, RunTaintReason) error
	lock     sync.Mutex
}

// Pin the same untagged member and device for the lifetime of one
// operation. An enclave cannot become a provisioning agent itself.
func (self *Sidecar) EnclaveTools(ctx context.Context, run, agent Id, live func(context.Context) bool, taint func(context.Context, RunTaintReason) error) (*EnclaveTools, error) {
	if self == nil || self.settings == nil || self.settings.Harness == nil || self.settings.Program == nil || run == (Id{}) || live == nil || taint == nil || ctx.Err() != nil || !live(ctx) {
		return nil, ErrSidecarGateDenied
	}
	store, err := self.EnclaveSettingsStore()
	if err != nil || store == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	place, err := store.place()
	if err != nil || place == nil || place.memberId == (Id{}) || place.sidecarId == (Id{}) || place.vaultId == (Id{}) {
		return nil, ErrSidecarGateDenied
	}
	// a keychain write or another check that holds what the capture reads is no answer about the person
	settled, _, end := serviceCallContext(ctx, self.settings.Program.ReviewCheckTimeout, self.settings.ClockOrReal())
	defer end()
	scope, err := self.captureSettledEnclaveMemberTeamScope(settled, place.memberId)
	if err != nil || scope == nil || scope.owner.identity.SidecarId != place.sidecarId {
		return nil, ErrSidecarGateDenied
	}
	tools := &EnclaveTools{core: self, store: store, place: place, scope: scope, run: run, agent: agent, live: live, taint: taint}
	if tools.current(ctx) == nil {
		return nil, ErrSidecarGateDenied
	}
	return tools, nil
}

// Whether scope, this operation's or its waiting request's, still stands. Other work that holds a lock the scope reads,
// such as a keychain write, says nothing of the person, so it is waited out for ReviewCheckTimeout. Nor does a new repo in
// the signed configuration, which an agent's own start makes while its first call may already wait.
func (self *EnclaveTools) stands(ctx context.Context, scope *MemberTeamScope) bool {
	settings := self.core.settings
	settled, _, end := serviceCallContext(ctx, settings.Program.ReviewCheckTimeout, settings.ClockOrReal())
	defer end()
	return remoteHarnessScopeStands(settled, scope)
}

// Unknown, missing or contradictory taint can never qualify as a W
// call, and a missing run cannot have commands sent on its behalf.
func (self *EnclaveTools) current(ctx context.Context) *RunFile {
	if self == nil || self.live == nil || ctx.Err() != nil {
		return nil
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if !self.live(ctx) || !self.stands(ctx, self.scope) {
		return nil
	}
	place, err := self.store.place()
	if err != nil || place == nil || place.memberId != self.place.memberId || place.sidecarId != self.place.sidecarId || place.vaultId != self.place.vaultId {
		return nil
	}
	runs, err := self.core.Runs()
	if err != nil || runs == nil {
		return nil
	}
	current, err := runs.Get(self.run)
	if err != nil || current == nil || current.RunId != self.run || current.Tainted != (len(current.TaintReasons) != 0) || current.Tainted != runs.Tainted(self.run) || !enclaveToolReasons(current.TaintReasons, runs.TaintReasons(self.run)) ||
		slices.Contains(current.TaintReasons, "") || slices.Contains(current.TaintReasons, RunTaintFileMissing) ||
		!self.stands(ctx, self.scope) || !self.live(ctx) || ctx.Err() != nil {
		return nil
	}
	return current
}

// A restarted daemon may have learned the reasons in a different
// order. Neither a duplicate nor a missing mark is a valid match.
func enclaveToolReasons(disk, memory []RunTaintReason) bool {
	if len(disk) != len(memory) {
		return false
	}
	for i, reason := range disk {
		if slices.Contains(disk[:i], reason) || !slices.Contains(memory, reason) {
			return false
		}
	}
	return true
}

// A fresh operation requires the provider's current version, without
// grace, acknowledgment or a dialog initiated by an agent.
func (self *EnclaveTools) disclosure(ctx context.Context, provider string) (uint32, error) {
	if !enclaveLaunchWord(provider) {
		return 0, ErrEnclaveSettingsInvalid
	}
	id := "enclave:" + provider
	check, err := self.core.ComputeDisclosureCheck()
	if err != nil || check == nil {
		return 0, &DisclosureRequiredError{Id: id, Scope: ComputeDisclosureScopePerson}
	}
	v, err := check.Check(ctx, id)
	if err != nil && !errors.Is(err, ErrDisclosureRequired) {
		return 0, err
	}
	if err == nil && v != nil && v.Page != nil && !v.Covered {
		return 0, v.Required("")
	}
	if err != nil || v == nil || v.Id != id || v.Scope != ComputeDisclosureScopePerson || !v.Asks || v.Version == 0 ||
		provider == EnclaveProviderCathedral && v.Version < 2 || !v.Covered || v.Acknowledged < v.Version {
		refusal := &DisclosureRequiredError{Id: id, Scope: ComputeDisclosureScopePerson}
		if v != nil && v.Id == id {
			refusal.Version = v.Version
		}
		return 0, refusal
	}
	return v.Version, nil
}

// A model sees verified public state and terms only. There are no
// addresses, credentials, private session fields or indexer identities.
type EnclaveToolCard struct {
	Name        string `json:"name"`
	Shape       string `json:"shape"`
	Provider    string `json:"provider"`
	Label       string `json:"label,omitempty"`
	Badge       string `json:"badge,omitempty"`
	Egress      string `json:"egress"`
	State       string `json:"state"`
	Incarnation uint64 `json:"incarnation"`
	Unreachable bool   `json:"unreachable,omitempty"`
	HourNanoUsd int64  `json:"hour_nano_usd,omitempty"`
}

// Do not probe the status or ask for a disclosure of an indexer. Read
// through one current approved file and refuse an ambiguous name.
func (self *EnclaveTools) named(ctx context.Context, name string) (*EnclaveSettingsRead, uint32, error) {
	if self.current(ctx) == nil || !enclaveLaunchWord(name) {
		return nil, 0, ErrSidecarGateDenied
	}
	id, err := self.store.ResolveName(ctx, name)
	if err != nil {
		return nil, 0, err
	}
	read, err := self.store.readAt(ctx, self.place, id)
	if err != nil || !enclaveToolFile(read, id, name) {
		return nil, 0, ErrEnclaveNameMissing
	}
	version, err := self.disclosure(ctx, read.File.Provider)
	if err != nil {
		return nil, 0, err
	}
	return read, version, nil
}

// A bad newer version may not be ignored to select a former role.
func enclaveToolFile(read *EnclaveSettingsRead, id Id, name string) bool {
	return read != nil && read.File != nil && read.Version != 0 && read.base == read.Version && len(read.PassedOver) == 0 &&
		read.EnclaveId == id && read.File.EnclaveId == id && read.File.Role == "agents" && read.File.Name == name
}

// Re-read the selected signed version after any external status read.
func (self *EnclaveTools) sameTarget(ctx context.Context, read *EnclaveSettingsRead, version uint32) bool {
	fresh, v, err := self.named(ctx, read.File.Name)
	return err == nil && v == version && fresh.EnclaveId == read.EnclaveId && fresh.Version == read.Version &&
		fresh.vaultId == read.vaultId && fresh.WriterSidecarId == read.WriterSidecarId && self.current(ctx) != nil
}

// An empty name lists the current user's agents' enclaves. Named
// status is an exact selection. Neither operation can trigger a launch.
func (self *EnclaveTools) Cards(ctx context.Context, name string) ([]*EnclaveToolCard, error) {
	if self.current(ctx) == nil {
		return nil, ErrSidecarGateDenied
	}
	var names []string
	if name != "" {
		names = []string{name}
	} else {
		if err := self.store.walk(ctx, func(file *EnclaveSettingsFile) error {
			if file.Role == "agents" {
				names = append(names, file.Name)
			}
			return nil
		}); err != nil {
			return nil, err
		}
		slices.Sort(names)
	}
	cards := []*EnclaveToolCard{}
	for _, candidate := range names {
		read, v, err := self.named(ctx, candidate)
		if err != nil {
			return nil, err
		}
		file := read.File
		card := &EnclaveSummary{EnclaveId: file.EnclaveId, Name: file.Name, Role: "agents", Shape: file.Shape, Provider: file.Provider,
			Label: file.Label, Egress: file.cardEgress(self.core.enclaveCardAcl()), State: "unavailable"}
		if file.Provider == EnclaveProviderCathedral {
			card.Label = ""
		}
		card.Badge = enclaveHolderBadge(file)
		if len(file.Incarnations) > 0 {
			last := file.Incarnations[len(file.Incarnations)-1]
			if last == nil {
				return nil, ErrEnclaveSettingsInvalid
			}
			card.Incarnation = last.Incarnation
			if launch, e := self.core.EnclaveLauncher(); e == nil && launch != nil {
				if inspect, ok := launch.host.(EnclaveInspector); ok {
					info, e := enclaveInspect(ctx, inspect, file.EnclaveId, last.Incarnation)
					if e != nil && !errors.Is(e, ErrEnclaveSettingsUnavailable) {
						return nil, e
					}
					hash := EnclaveBootstrapSha256(last.Bootstrap)
					if e == nil {
						if err := card.apply(info, hash[:]); err != nil {
							return nil, err
						}
					}
				}
			}
		}
		if !self.sameTarget(ctx, read, v) {
			return nil, ErrEnclaveSettingsConflict
		}
		cards = append(cards, &EnclaveToolCard{Name: card.Name, Shape: card.Shape, Provider: card.Provider, Label: card.Label, Badge: card.Badge,
			Egress: card.Egress, State: card.State, Incarnation: card.Incarnation, Unreachable: card.Unreachable, HourNanoUsd: card.HourNanoUsd})
	}
	if self.current(ctx) == nil {
		return nil, ErrSidecarGateDenied
	}
	return cards, nil
}
