//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

// How the network's indexer enclave gets its key (DESIGN-COMPUTE §11.7 step 7 and "The device's source"; DESIGN §7.8,
// D-TEAM-7). The key is an Owner's or Admin's to make. No daemon has an admin path and no Sidecar holds a person's
// sign-in, so the program the person signed in to makes it: `ur`, with an admin token for that one command, or the app,
// with its own sign-in, whether the Sidecar runs in the app or in `ur daemon`.
//
//	stand    before the launch that program says it is there for the enclave, and waits
//	command  once the incarnation's admission stands, the launch hands it the one command (EnclaveIndexerKeyCommand)
//	answer   it runs the command itself and answers the key alone, which the launch seals to the incarnation
//
// The launch never holds an admin token or a sign-in, and asks for nothing but that command: one program stands for an
// enclave at a time, and one answer is taken from it. A launch with nobody standing starts nothing. Over `ur daemon`
// every caller is the daemon's own person, under the rules of its control socket (cli/cmd_enclave_key.go).

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// Nobody signed in stands by to make the indexer's key, or they made none.
var ErrEnclaveKeyUnanswered = errors.New("the indexer's key takes the sign-in of an Owner or Admin, and nobody signed in made it")

// The relay's bounds.
type EnclaveKeyRelaySettings struct {
	// How long a launch waits for the signed-in process to stand by: 10 seconds.
	StandTimeout time.Duration
	// How long a command waits for that process's key: 2 minutes.
	AnswerTimeout time.Duration
}

// The defaults, the only place one is set.
func DefaultEnclaveKeyRelaySettings() *EnclaveKeyRelaySettings {
	return &EnclaveKeyRelaySettings{StandTimeout: 10 * time.Second, AnswerTimeout: 2 * time.Minute}
}

// See the file header. Safe for concurrent use.
type EnclaveKeyRelay struct {
	clock    Clock
	settings *EnclaveKeyRelaySettings

	stateLock sync.Mutex
	// The processes standing by, by the enclave's own tag.
	stands map[Id]*enclaveKeyStand
	// Closed and replaced whenever one more stands.
	stood chan struct{}
}

var _ EnclaveAdminCommandRunner = (*EnclaveKeyRelay)(nil)

// One process standing by for one enclave.
type enclaveKeyStand struct {
	// The command, once, and its key, once; an empty key is a refusal.
	command chan *AdminCommand
	key     chan string
	// Whether the command was handed over, so a key is due.
	due bool
}

// A relay on clock, nil for the machine's own; nil settings take the defaults.
func NewEnclaveKeyRelay(clock Clock, settings *EnclaveKeyRelaySettings) *EnclaveKeyRelay {
	if clock == nil {
		clock = RealClock{}
	}
	if settings == nil {
		settings = DefaultEnclaveKeyRelaySettings()
	}
	return &EnclaveKeyRelay{clock: clock, settings: settings, stands: map[Id]*enclaveKeyStand{}, stood: make(chan struct{})}
}

// The command that makes the indexer's key for enclaveId: one use, the settings' AuthKeyDuration, and the enclave's two
// tags. The process that will run it gets its admin token for exactly these bytes.
func EnclaveIndexerKeyCommand(enclaveId Id, settings *EnclaveSettings) (*AdminCommand, error) {
	if enclaveId == (Id{}) {
		return nil, ErrEnclaveAdmitInvalid
	}
	if settings == nil {
		settings = DefaultEnclaveSettings()
	}
	return enclaveAuthKeyCommand(settings, &enclaveId)
}

// Stands by for enclaveId until the daemon asks for its key, and answers the command. The process then has
// AnswerTimeout to Answer it. ErrEnclaveSettingsConflict while another stands for the same enclave.
func (self *EnclaveKeyRelay) Stand(ctx context.Context, enclaveId Id) (*AdminCommand, error) {
	if enclaveId == (Id{}) {
		return nil, ErrEnclaveSettingsInvalid
	}
	tagId := EnclaveIdTagAtom(enclaveId)
	stand := &enclaveKeyStand{command: make(chan *AdminCommand, 1), key: make(chan string, 1)}
	joined := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.stands[tagId] != nil {
			return false
		}
		self.stands[tagId] = stand
		close(self.stood)
		self.stood = make(chan struct{})
		return true
	}()
	if !joined {
		return nil, ErrEnclaveSettingsConflict
	}
	select {
	case command := <-stand.command:
		return command, nil
	case <-ctx.Done():
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if stand.due {
		// the command crossed the caller's end, so nobody runs it
		stand.due = false
		stand.key <- ""
		return nil, ctx.Err()
	}
	self.leaveWithLock(tagId, stand)
	return nil, ctx.Err()
}

// Takes the key the standing process made, "" where it made none. ErrEnclaveSettingsConflict where none is due.
func (self *EnclaveKeyRelay) Answer(enclaveId Id, key string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stand := self.stands[EnclaveIdTagAtom(enclaveId)]
	if stand == nil || !stand.due {
		return ErrEnclaveSettingsConflict
	}
	stand.due = false
	stand.key <- key
	return nil
}

// Returns once a process stands for enclaveId, ErrEnclaveKeyUnanswered after StandTimeout: what a launch checks before
// it asks anybody to approve a room.
func (self *EnclaveKeyRelay) AwaitStand(ctx context.Context, enclaveId Id) error {
	tagId := EnclaveIdTagAtom(enclaveId)
	timeout := self.clock.After(self.settings.StandTimeout)
	for {
		standing, stood := func() (bool, chan struct{}) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.stands[tagId] != nil, self.stood
		}()
		if standing {
			return nil
		}
		select {
		case <-stood:
		case <-timeout:
			return ErrEnclaveKeyUnanswered
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// See EnclaveAdminCommandRunner: the indexer's key command alone, run by the process that stands for its enclave.
func (self *EnclaveKeyRelay) RunAdminCommand(ctx context.Context, command *AdminCommand) ([]byte, error) {
	request, err := enclaveAuthKeyRequestOf(command)
	if err != nil {
		return nil, err
	}
	tagId, ok := request.indexerTagId()
	if !ok {
		return nil, fmt.Errorf("%w: a sign-in makes the indexer enclave's key alone", ErrSidecarGateDenied)
	}
	stand := func() *enclaveKeyStand {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		stand := self.stands[tagId]
		if stand == nil || stand.due {
			return nil
		}
		stand.due = true
		stand.command <- &AdminCommand{Method: command.Method, Path: command.Path, Body: slices.Clone(command.Body)}
		return stand
	}()
	if stand == nil {
		return nil, ErrEnclaveKeyUnanswered
	}
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		stand.due = false
		self.leaveWithLock(tagId, stand)
	}()
	select {
	case key := <-stand.key:
		if key == "" {
			return nil, ErrEnclaveKeyUnanswered
		}
		return json.Marshal(&enclaveAuthKeyResult{AuthKey: key})
	case <-self.clock.After(self.settings.AnswerTimeout):
		return nil, ErrEnclaveKeyUnanswered
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Forgets a process that stands no longer.
func (self *EnclaveKeyRelay) leaveWithLock(tagId Id, stand *enclaveKeyStand) {
	if self.stands[tagId] == stand {
		delete(self.stands, tagId)
	}
}
