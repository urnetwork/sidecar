//go:build !ios_extension && !sidecar_http

// The person's computers that serve outside assistants, as each of their devices shows them (owner decision 1597). The
// switch itself and every sign-in stay on the computer (assistant_server.go). What the others need to know, that it is on
// and at which address, that computer writes into the person's own secret repo, beside their git hosts, where their
// devices and nobody else read it:
//
//	assistants/<sha256 of the device's id>.json    {"format", "sidecar_id", "address", "on_ms"}
//
// A row counts while a device of the person's signed it, the network still has the computer, and the address is that
// computer's own. It says that the person turned it on, not that the computer is awake.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

const (
	assistantComponentName    = "assistants"
	assistantComputerFormat   = 1
	assistantComputerFolder   = "assistants"
	assistantComputerMaxCount = 64
)

// What a page of assistants shows changed: a computer of the person's, or an assistant on this one. It carries nothing of
// either.
const SidecarEventAssistants SidecarEventKind = "assistants"

// How a computer stands as a server of assistants, for its own screens.
type AssistantServerStatus struct {
	Refusal AssistantServeRefusal `json:"refusal,omitempty"`
	On      bool                  `json:"on"`
	// The address is up. False while On: it is being set up, or this computer has no connection.
	Reachable bool   `json:"reachable"`
	Address   string `json:"address,omitempty"`
	// Asks are taken until then; 0 for not now.
	WindowEndMs int64 `json:"window_end_ms,omitempty"`
	// The requests that wait for the person's answer now.
	Waiting int `json:"waiting,omitempty"`
	// What this computer kept doesn't read, so it serves nobody: turning it on starts anew.
	Unread bool `json:"unread,omitempty"`
	// Of a cloud computer: the request to turn it on waits for the person's yes.
	Asked bool `json:"asked,omitempty"`
}

// One computer that the person turned on.
type AssistantComputer struct {
	SidecarId Id     `json:"sidecar_id"`
	Name      string `json:"name,omitempty"`
	Address   string `json:"address"`
	OnMs      int64  `json:"on_ms"`
	Here      bool   `json:"here,omitempty"`
}

// What a page of assistants is drawn from, beside the list of what lasts (StandingApprovalAssistant).
type AssistantsView struct {
	// This device's own standing. Its Refusal says why it can't serve, on a phone and in a browser too.
	Here *AssistantServerStatus `json:"here"`
	// In the order of their names.
	Computers []*AssistantComputer `json:"computers"`
	// The other computers can't be read now.
	Unread bool `json:"unread,omitempty"`
}

// What a serving computer writes about itself for the person's other devices: which computer it is, its address and since when.
type assistantComputerRow struct {
	Format    int    `json:"format"`
	SidecarId Id     `json:"sidecar_id"`
	Address   string `json:"address"`
	OnMs      int64  `json:"on_ms"`
}

// The server on this device, where there is one.
type assistantsHere interface {
	Status() *AssistantServerStatus
	TurnOn(ctx context.Context) error
	TurnOff(ctx context.Context) error
	OpenWindow() error
	approvalIds() (map[Id]bool, error)
	end(approvalId Id)
}

// A Sidecar's outside assistants.
type Assistants struct {
	sidecar *Sidecar
	sealer  *DeviceSealer
	here    atomic.Pointer[assistantsHere]
	// the switch, where this is a person's cloud computer
	cloud atomic.Pointer[assistantsCloudHere]
}

// Gives every Sidecar its Assistants component, which seals what it keeps to the device.
func init() {
	registerComputeComponent(assistantComponentName, func(sidecar *Sidecar) (*Assistants, error) {
		sealer, err := newSidecarDeviceSealer(sidecar)
		if err != nil {
			return nil, err
		}
		return &Assistants{sidecar: sidecar, sealer: sealer}, nil
	}, nil)
}

// The Sidecar's outside assistants, ErrComputeComponentUnavailable where it has none.
func (self *Sidecar) Assistants() (*Assistants, error) {
	return sidecarComputeComponent[Assistants](self, assistantComponentName)
}

// Why this device can't serve, by the one rule.
func (self *Assistants) Refusal() AssistantServeRefusal {
	facts := &AssistantServeFacts{}
	platform := DeviceSealPlatformOfGoos(assistantGoos)
	facts.Phone = platform == DeviceSealPlatformIos || platform == DeviceSealPlatformAndroid
	facts.Page = platform == DeviceSealPlatformPage || assistantGoos == "js"
	me, err := self.sealer.host.self()
	if err != nil {
		if facts.Phone || facts.Page {
			facts.Network = true
		}
		return facts.Refusal()
	}
	enclave, enclaveErr := self.sealer.host.enclave(me.SidecarId)
	facts.Network, facts.Enclave = enclaveErr == nil, enclave
	if me.MemberId != nil && !me.ReadOnly {
		consented, err := self.sealer.host.consented(me.SidecarId, *me.MemberId)
		if err != nil {
			facts.Network = facts.Phone || facts.Page
		}
		facts.MemberDevice = consented
	}
	if facts.Enclave {
		self.cloudFacts(facts, me.SidecarId)
	}
	return facts.Refusal()
}

// The server on this device, nil for none.
func (self *Assistants) server() assistantsHere {
	if here := self.here.Load(); here != nil {
		return *here
	}
	return nil
}

// Where the named computer's row stands among the files the person's devices share.
func assistantComputerPath(sidecarId Id) string {
	return gitHostRowPath(assistantComputerFolder, sidecarId.String())
}

// Writes for the person's other devices whether this computer serves, and at which address.
func (self *Assistants) announce(ctx context.Context, on bool, address string) error {
	setup, err := self.sidecar.GitHostSetup()
	if err != nil {
		return err
	}
	me, err := self.sealer.host.self()
	if err != nil {
		return err
	}
	if me.MemberId == nil {
		return ErrSidecarNoIdentity
	}
	path := assistantComputerPath(me.SidecarId)
	if !on {
		// a computer that never served leaves no trace, and makes no repo for saying so
		repoId, err := setup.main(ctx, *me.MemberId)
		if err != nil || repoId == (Id{}) {
			return err
		}
	}
	onMs := self.sidecar.clock.Now().UnixMilli()
	return setup.changeFile(ctx, gitHostActName, path, setup.readRow, func(memberId Id, content []byte) (any, error) {
		if !on {
			return nil, nil
		}
		row := &assistantComputerRow{}
		if json.Unmarshal(content, row) == nil && row.Address == address && row.SidecarId == me.SidecarId {
			onMs = row.OnMs
		}
		return &assistantComputerRow{Format: assistantComputerFormat, SidecarId: me.SidecarId, Address: address, OnMs: onMs}, nil
	})
}

// The row as it counts for networkId, nil for one that doesn't: another file's, or an address that isn't its computer's.
func parseAssistantComputer(content []byte, name string, networkId Id) *assistantComputerRow {
	row := &assistantComputerRow{}
	if json.Unmarshal(content, row) != nil || row.Format != assistantComputerFormat || row.SidecarId == (Id{}) ||
		assistantComputerPath(row.SidecarId) != assistantComputerFolder+"/"+name {
		return nil
	}
	address, err := url.Parse(row.Address)
	if err != nil || address.Scheme != "https" || address.Path != AssistantMcpPath || row.Address != "https://"+address.Host+AssistantMcpPath {
		return nil
	}
	if label, _, _ := strings.Cut(address.Host, "."); label != AssistantLabel(networkId, row.SidecarId) {
		return nil
	}
	return row
}

// What this device knows of the person's computers and of itself.
func (self *Assistants) View(ctx context.Context) (*AssistantsView, error) {
	view := &AssistantsView{Here: &AssistantServerStatus{Refusal: self.Refusal()}}
	if here := self.server(); here != nil {
		view.Here = here.Status()
	} else if view.Here.Refusal == AssistantServes {
		view.Here.Refusal = AssistantServeRefusedApp
	}
	networkId := self.sidecar.enrolledNetworkId()
	me, err := self.sealer.host.self()
	if err != nil || networkId == nil || me.MemberId == nil {
		view.Unread = true
		return view, nil
	}
	if err := self.computers(ctx, view, *networkId, me); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		view.Unread = true
	}
	if view.Here.On && !slices.ContainsFunc(view.Computers, func(computer *AssistantComputer) bool { return computer.Here }) && view.Here.Address != "" {
		// it is on and the row hasn't landed
		view.Computers = append(view.Computers, &AssistantComputer{SidecarId: me.SidecarId, Address: view.Here.Address, Here: true})
	}
	names := self.sidecar.deviceNames()
	for _, computer := range view.Computers {
		computer.Name = names[computer.SidecarId]
	}
	slices.SortFunc(view.Computers, func(a *AssistantComputer, b *AssistantComputer) int {
		if order := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); order != 0 {
			return order
		}
		return a.SidecarId.Cmp(b.SidecarId)
	})
	return view, nil
}

// Reads the rows of the person's computers into view.
func (self *Assistants) computers(ctx context.Context, view *AssistantsView, networkId Id, me *deviceSealSelf) error {
	setup, err := self.sidecar.GitHostSetup()
	if err != nil {
		return err
	}
	repoId, err := setup.main(ctx, *me.MemberId)
	if err != nil || repoId == (Id{}) {
		return err
	}
	names, err := setup.repos.listFiles(ctx, repoId, assistantComputerFolder)
	if err != nil {
		return err
	}
	for _, name := range names[:min(len(names), assistantComputerMaxCount)] {
		content, _, err := setup.readRow(ctx, repoId, *me.MemberId, assistantComputerFolder+"/"+name)
		if errors.Is(err, ErrGitHostAccessInvalid) {
			continue
		}
		if err != nil {
			return err
		}
		row := parseAssistantComputer(content, name, networkId)
		if row == nil || !self.stands(row.SidecarId) || row.SidecarId == me.SidecarId && !view.Here.On {
			continue
		}
		view.Computers = append(view.Computers, &AssistantComputer{SidecarId: row.SidecarId, Address: row.Address, OnMs: row.OnMs, Here: row.SidecarId == me.SidecarId})
	}
	return nil
}

// Whether the network still has the person's computer: one that it dropped serves nobody, whatever it says itself.
func (self *Assistants) stands(sidecarId Id) bool {
	me, err := self.sealer.host.self()
	if err != nil || me.MemberId == nil {
		return false
	}
	consented, err := self.sealer.host.consented(sidecarId, *me.MemberId)
	return err == nil && consented || self.cloudOf(sidecarId, *me.MemberId)
}

// The assistants that may use a computer of the person's now. On this computer its own rows are the last word; of every
// other one the log says what stands. The cancel is the end everywhere: the computer asks for it before each call.
func (self *Assistants) standing(selfId Id, clock Clock) *standingApprovalSource {
	return &standingApprovalSource{
		kinds: []StandingApprovalKind{StandingApprovalAssistant},
		read: func(ctx context.Context, facts []*standingApprovalFact) ([]*StandingApproval, error) {
			var heldIds map[Id]bool
			here := self.server()
			if here != nil {
				var err error
				if heldIds, err = here.approvalIds(); err != nil {
					return nil, err
				}
			}
			nowMs := clockOrReal(clock).Now().UnixMilli()
			approvals := []*StandingApproval{}
			for _, fact := range facts {
				if fact.kind != StandingApprovalAssistant || !fact.stands() || fact.usedMs == 0 {
					// a yes that came after the assistant had given up let nobody in
					continue
				}
				approval := fact.approval(standingApprovalId(fact.kind, fact.key))
				if approval.ExpiresMs <= nowMs || !self.stands(approval.SidecarId) || here != nil && approval.SidecarId == selfId && !heldIds[fact.approvalId()] {
					continue
				}
				approvals = append(approvals, approval)
			}
			return approvals, nil
		},
		end: func(ctx context.Context, approval *StandingApproval, check SidecarPresenceCheck) (standingApprovalEnd, error) {
			here := self.server()
			if here == nil || approval.SidecarId != selfId || len(approval.ApprovalIds) == 0 {
				return standingApprovalEndsByCancel, nil
			}
			here.end(approval.ApprovalIds[0])
			return standingApprovalEnded, nil
		},
	}
}

// How long TurnOn waits for the address to stand.
const assistantTurnOnTimeout = 20 * time.Second

var (
	// The computer can't serve; AssistantServeRefusal says why.
	ErrAssistantServe = errors.New("assistants: this computer can't serve assistants")
	ErrAssistantOff   = errors.New("assistants: this is turned off on this computer")
)

// Turns this computer's serving on: the person's own confirmed act, which the caller holds it to. refused is an
// AssistantsRefused* value where nothing was done.
func (self *Assistants) TurnOn(ctx context.Context) (refused string, err error) {
	return self.act(func(here assistantsHere) error {
		ctx, cancel := context.WithTimeout(ctx, assistantTurnOnTimeout)
		defer cancel()
		return here.TurnOn(ctx)
	})
}

// Turns it off and ends every assistant of this computer: the person's own confirmed act. AssistantsRefusedNotKept is that
// it is off and may be on again after a restart.
func (self *Assistants) TurnOff(ctx context.Context) (refused string, err error) {
	return self.act(func(here assistantsHere) error {
		if err := here.TurnOff(ctx); err != nil {
			return errors.Join(errAssistantNotKept, err)
		}
		return nil
	})
}

// Takes new assistants' requests from now on for a while: the person's own act.
func (self *Assistants) Connect(ctx context.Context) (refused string, err error) {
	return self.act(func(here assistantsHere) error { return here.OpenWindow() })
}

// Runs an act on the assistants served here and answers with the word that says why it was refused, or none when it was done.
func (self *Assistants) act(act func(here assistantsHere) error) (string, error) {
	here := self.server()
	if here == nil || self.Refusal() != AssistantServes {
		return AssistantsRefusedDevice, nil
	}
	err := act(here)
	switch {
	case errors.Is(err, errAssistantNotKept):
		return AssistantsRefusedNotKept, nil
	case errors.Is(err, ErrAssistantOff):
		return AssistantsRefusedOff, nil
	case errors.Is(err, ErrAssistantServe):
		return AssistantsRefusedDevice, nil
	}
	return "", err
}

var errAssistantNotKept = errors.New("assistants: it is off, and this couldn't be kept")

// The daemon's methods, for ur and the apps on this computer.
const (
	DaemonMethodAssistantsStatus  = "assistants.status"
	DaemonMethodAssistantsTurnOn  = "assistants.turn_on"
	DaemonMethodAssistantsTurnOff = "assistants.turn_off"
	DaemonMethodAssistantsConnect = "assistants.connect"
)

// Which of the daemon's networks a call about outside assistants is for, or the default one.
type DaemonAssistantsParams struct {
	Network string `json:"network,omitempty"`
}

// Every method's answer: how it is now. Refused is why nothing was done, an AssistantsRefused* value.
type DaemonAssistantsReply struct {
	View    *AssistantsView `json:"view"`
	Refused string          `json:"refused,omitempty"`
}

const (
	// This device can't serve: View.Here.Refusal.
	AssistantsRefusedDevice = "device"
	// Asks are taken once it is on.
	AssistantsRefusedOff = "off"
	// It is off now and couldn't be kept so: it would be on again after a restart.
	AssistantsRefusedNotKept = "not_kept"
)
