// ur keys add-presence, rm and ls (MCP-M3-09; §16.6's register, remove, first key and labels rows, D-MCP-19, FS-124),
// cmd_keys.go's other parts:
//
//	ur keys add-presence   a new presence key on this host's authenticator, its KeyRegister signed after the person's
//	                       yes on /dev/tty, never through MCP or a hook: the key's own proof, and the countersignature
//	                       of a live key this device registered where it holds one; a member's first key registers so
//	ur keys rm <key_id>    the KeyRevoke of one of the member's keys, after the same yes, only from a device that
//	                       registered a live presence key of its own, under its countersignature
//	ur keys ls             the member's live presence keys, each with its registering device, its position in the log
//	                       and whether this host holds it, then its SSH keys (cmd_keys_ssh.go)
//
// The deciding methods are Confirm methods, so only a confirmed control call reaches them. The authenticator asks the
// person itself, for biometry, a passcode or a touch: a refusal or a failure signs nothing.
//
// An app's page reads the same methods, so a reply says by an id, and never by an error's text, why no key can be made,
// what still waits for the network's log and why a change was refused.

package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The control methods ur keys calls for presence keys.
const (
	urMethodKeysList        = "keys.list"
	urMethodKeysAddPresence = "keys.add_presence"
	urMethodKeysRemove      = "keys.remove"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urKeysPresenceMethods)
}

// What the presence key methods act on: a target hosting a Sidecar, of the network a call names (namedSidecar), on a
// daemon with or without an authenticator.
type urKeysPresenceTarget interface {
	// The member's live presence keys, and whether this host has an authenticator.
	presenceKeys(network string) ([]*sidecar.SidecarPresenceKey, bool, error)
	// Why no key can be made on this host's authenticator now, an id of presence_refusal.go, "" where one can.
	presenceReason() string
	// The key_ids whose registration, and those whose removal, this device signed and the log does not have yet.
	pendingPresenceKeyIds(network string) (registered [][]byte, revoked [][]byte, err error)
	// The new key of call, which the person confirmed.
	addPresenceKey(ctx context.Context, network string, call *sidecar.DaemonCall) (*sidecar.SidecarPresenceKey, error)
	// The removal of call, which the person confirmed.
	removeKey(ctx context.Context, network string, call *sidecar.DaemonCall, keyId []byte) error
}

func (self *urDaemonNetwork) presenceKeys(network string) ([]*sidecar.SidecarPresenceKey, bool, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, false, err
	}
	provider := self.daemon.PresenceProvider()
	keys, err := running.PresenceKeys(provider)
	return keys, provider != nil, err
}

// A target that knows whether the person is asked for a recovery code before their first key.
type urKeysRecoveryTarget interface {
	asksRecoveryCodeFirst(network string) bool
}

// See urKeysRecoveryTarget.
func (self *urDaemonNetwork) asksRecoveryCodeFirst(network string) bool {
	running, err := self.namedSidecar(network)
	return err == nil && running.AsksRecoveryCodeFirst()
}

// An authenticator that can say beforehand why no key can be made on it.
type urPresenceReasoner interface {
	// See urKeysPresenceTarget.
	presenceReason() string
}

func (self *urDaemonNetwork) presenceReason() string {
	if reasoner, ok := self.daemon.PresenceProvider().(urPresenceReasoner); ok {
		return reasoner.presenceReason()
	}
	return ""
}

func (self *urDaemonNetwork) pendingPresenceKeyIds(network string) ([][]byte, [][]byte, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, nil, err
	}
	return running.PendingPresenceKeyIds()
}

// An authenticator whose prompts are the person's time in call: outside the daemon's bound for its own work, each for
// urPresencePromptTimeout, and over once the caller is gone.
type urPresenceOfCall struct {
	sidecar.PresenceProvider
	call *sidecar.DaemonCall
}

func (self *urPresenceOfCall) wait(ctx context.Context) (context.Context, func()) {
	callCtx, end := self.call.PersonWait(ctx)
	promptCtx, cancel := context.WithTimeout(callCtx, urPresencePromptTimeout)
	return promptCtx, func() {
		cancel()
		end()
	}
}

// See PresenceProvider.
func (self *urPresenceOfCall) Register(ctx context.Context) (*sidecar.PresenceKeyHandle, error) {
	promptCtx, end := self.wait(ctx)
	defer end()
	return self.PresenceProvider.Register(promptCtx)
}

// See PresenceProvider.
func (self *urPresenceOfCall) Assert(ctx context.Context, keyId []byte, message []byte) (*bridge.WebAuthnEvidence, error) {
	promptCtx, end := self.wait(ctx)
	defer end()
	return self.PresenceProvider.Assert(promptCtx, keyId, message)
}

// check with its prompt outside the daemon's bound too. Nil for none.
func urPresenceCheckOfCall(ctx context.Context, call *sidecar.DaemonCall, check sidecar.SidecarPresenceCheck) sidecar.SidecarPresenceCheck {
	if check == nil {
		return nil
	}
	return func(countersignedBytes []byte) (*bridge.WebAuthnEvidence, error) {
		_, end := call.PersonWait(ctx)
		defer end()
		return check(countersignedBytes)
	}
}

func (self *urDaemonNetwork) addPresenceKey(ctx context.Context, network string, call *sidecar.DaemonCall) (*sidecar.SidecarPresenceKey, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	provider := self.daemon.PresenceProvider()
	if provider == nil {
		return nil, sidecar.ErrPresenceUnavailable
	}
	return running.RegisterPresenceKey(ctx, &urPresenceOfCall{PresenceProvider: provider, call: call}, sidecar.SidecarActConfirmed,
		urPresenceCheckOfCall(ctx, call, self.daemon.PresencePrompt(running)))
}

func (self *urDaemonNetwork) removeKey(ctx context.Context, network string, call *sidecar.DaemonCall, keyId []byte) error {
	running, err := self.namedSidecar(network)
	if err != nil {
		return err
	}
	return running.RevokePresenceKey(ctx, keyId, self.daemon.PresenceProvider(), sidecar.SidecarActConfirmed,
		urPresenceCheckOfCall(ctx, call, self.daemon.PresencePrompt(running)))
}

// One key as keys.list answers it: ids, positions and times, never a public key.
type urPresenceKeyItem struct {
	KeyId                string     `json:"key_id"`
	Alg                  string     `json:"alg"`
	RegisteringSidecarId sidecar.Id `json:"registering_sidecar_id"`
	Position             uint64     `json:"position"`
	NotAfterMillis       int64      `json:"not_after_millis"`
	Held                 bool       `json:"held,omitempty"`
}

// keys.list's reply.
type urPresenceKeysReply struct {
	Keys []*urPresenceKeyItem `json:"keys"`
	// the member's live SSH keys, where the target hosts them (cmd_keys_ssh.go)
	SshKeys []*urSshKeyItem `json:"ssh_keys,omitempty"`
	// whether this host has an authenticator a new key can be made on
	Authenticator bool `json:"authenticator,omitempty"`
	// why none can be made on it now, an id of presence_refusal.go
	Reason string `json:"reason,omitempty"`
	// the person has this device alone and no recovery code: they are asked for one before their first key
	AsksRecoveryCode bool `json:"asks_recovery_code,omitempty"`
	// the key_ids this device registered, and removed, and the network's log does not have yet
	Adding   []string `json:"adding,omitempty"`
	Removing []string `json:"removing,omitempty"`
}

// keys.remove's params.
type urKeysRemoveParams struct {
	// The daemon's network, where it hosts several. Empty for the only one hosted.
	Network string `json:"network,omitempty"`
	KeyId   string `json:"key_id"`
}

// How a change of the keys ended, keys.remove's reply.
type urPresenceKeyChange struct {
	// why the person's check did not pass or the authenticator refused, an id of presence_refusal.go: nothing changed
	Refused string `json:"refused,omitempty"`
	// signed and kept, and not yet in the network's log
	Pending bool `json:"pending,omitempty"`
}

// keys.add_presence's reply, the key but for a refusal.
type urPresenceKeyAdded struct {
	*urPresenceKeyItem
	*urPresenceKeyChange
}

// The change that err is, or err where it is none: a change that waits was signed, whatever else err says.
func urPresenceKeyChangeOf(err error) (*urPresenceKeyChange, error) {
	var refusal *urPresenceRefusal
	switch {
	case err == nil:
		return &urPresenceKeyChange{}, nil
	case errors.Is(err, sidecar.ErrSidecarActPending):
		return &urPresenceKeyChange{Pending: true}, nil
	case errors.As(err, &refusal):
		return &urPresenceKeyChange{Refused: refusal.id}, nil
	case errors.Is(err, sidecar.ErrPresenceUnavailable):
		return &urPresenceKeyChange{Refused: urPresenceUnsupportedId}, nil
	case errors.Is(err, sidecar.ErrPresenceNoKey):
		return &urPresenceKeyChange{Refused: urPresenceLostId}, nil
	}
	return nil, err
}

// A refusal as a terminal says it. A computer without an authenticator says so, since nothing here could have signed.
func (self *urPresenceKeyChange) err() error {
	switch self.Refused {
	case "":
		return nil
	case urPresenceUnsupportedId:
		return fmt.Errorf("%w (%s), so nothing changed", sidecar.ErrPresenceUnavailable, self.Refused)
	}
	return fmt.Errorf("the authenticator signed nothing (%s), so nothing changed", self.Refused)
}

func urKeyIdsHex(keyIds [][]byte) []string {
	encoded := []string{}
	for _, keyId := range keyIds {
		encoded = append(encoded, hex.EncodeToString(keyId))
	}
	return encoded
}

// A key as keys.list answers it.
func urPresenceKeyItemOf(key *sidecar.SidecarPresenceKey) *urPresenceKeyItem {
	return &urPresenceKeyItem{
		KeyId:                hex.EncodeToString(key.KeyId),
		Alg:                  key.Alg.String(),
		RegisteringSidecarId: key.RegisteringSidecarId,
		Position:             key.Position,
		NotAfterMillis:       key.NotAfter.UnixMilli(),
		Held:                 key.Held,
	}
}

// The presence key methods over target, when it hosts a Sidecar.
func urKeysPresenceMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	keys, ok := target.(urKeysPresenceTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodKeysList,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urNetworkParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				presenceKeys, authenticator, err := keys.presenceKeys(params.Network)
				if err != nil {
					return nil, err
				}
				adding, removing, err := keys.pendingPresenceKeyIds(params.Network)
				if err != nil {
					return nil, err
				}
				reply := &urPresenceKeysReply{
					Keys: []*urPresenceKeyItem{}, Authenticator: authenticator, Reason: keys.presenceReason(),
					Adding: urKeyIdsHex(adding), Removing: urKeyIdsHex(removing),
				}
				if recovery, ok := target.(urKeysRecoveryTarget); ok {
					reply.AsksRecoveryCode = recovery.asksRecoveryCodeFirst(params.Network)
				}
				for _, key := range presenceKeys {
					reply.Keys = append(reply.Keys, urPresenceKeyItemOf(key))
				}
				if sshTarget, ok := target.(urKeysSshTarget); ok {
					sshKeys, err := sshTarget.sshKeys(params.Network)
					if err != nil {
						return nil, err
					}
					for _, key := range sshKeys {
						reply.SshKeys = append(reply.SshKeys, urSshKeyItemOf(key))
					}
				}
				return reply, nil
			},
		},
		{
			Name:    urMethodKeysAddPresence,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urNetworkParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				key, err := keys.addPresenceKey(ctx, params.Network, call)
				change, err := urPresenceKeyChangeOf(err)
				if err != nil {
					return nil, err
				}
				added := &urPresenceKeyAdded{urPresenceKeyChange: change}
				if key != nil {
					added.urPresenceKeyItem = urPresenceKeyItemOf(key)
				}
				return added, nil
			},
		},
		{
			Name:    urMethodKeysRemove,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urKeysRemoveParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, errors.New("a removal takes a key id")
				}
				keyId, err := hex.DecodeString(params.KeyId)
				if err != nil || len(keyId) == 0 {
					return nil, errors.New("a removal takes a key id in hex")
				}
				return urPresenceKeyChangeOf(keys.removeKey(ctx, params.Network, call, keyId))
			},
		},
	}
}

// How long the daemon's presence prompt may stand.
func urPresenceCheckTimeout() time.Duration {
	return sidecar.DefaultSidecarSettings().Ingest.PresencePromptTimeout
}

// ur keys add-presence: after the person's yes on /dev/tty, a new key on this host's authenticator.
func runUrKeysAddPresence(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	question := "Register a presence key on this host? The authenticator asks for biometry, a passcode or a touch."
	listed := &urPresenceKeysReply{}
	if err := cli.callDaemon(ctx, urMethodKeysList, &urNetworkParams{Network: network}, false, listed); err != nil {
		return err
	}
	if listed.AsksRecoveryCode {
		question = "This is your only device, and you have no recovery code. If you lose it, only a code brings you back: " +
			"ur keychain recovery-rotate makes one. Register a presence key without a code?"
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	return urAddPresenceKey(ctx, cli, network)
}

// The confirmed call that registers a key in network, and its line.
func urAddPresenceKey(ctx context.Context, cli *urCli, network string) error {
	key := &urPresenceKeyItem{}
	change := &urPresenceKeyChange{}
	// the authenticator makes the key and signs with it, and a key that is here already may have to approve it
	timeout := 2*urPresencePromptTimeout + urPresenceCheckTimeout() + cli.settings.CallTimeout
	if err := cli.callDaemonWithin(ctx, timeout, urMethodKeysAddPresence, &urNetworkParams{Network: network}, true, &urPresenceKeyAdded{key, change}); err != nil {
		return err
	}
	if err := change.err(); err != nil {
		return err
	}
	if change.Pending {
		cli.printf("presence key %s made, %s; the network has not taken its registration yet\n", key.KeyId, key.Alg)
		return nil
	}
	cli.printf("presence key %s registered, %s\n", key.KeyId, key.Alg)
	return nil
}

// ur keys rm <key_id>: after the person's yes on /dev/tty, the key's KeyRevoke.
func runUrKeysRemove(ctx context.Context, cli *urCli, options docopt.Opts) error {
	keyIdText, _ := options.String("<key_id>")
	if _, err := hex.DecodeString(keyIdText); err != nil || keyIdText == "" {
		return fmt.Errorf("%q is not a key id", keyIdText)
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Remove key %s? Nothing it signed is undone.", keyIdText))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	change := &urPresenceKeyChange{}
	if err := cli.callDaemonWithin(ctx, urPresenceCheckTimeout()+cli.settings.CallTimeout, urMethodKeysRemove, &urKeysRemoveParams{Network: urOptionString(options, "--network"), KeyId: keyIdText}, true, change); err != nil {
		return err
	}
	if err := change.err(); err != nil {
		return err
	}
	if change.Pending {
		cli.printf("key %s: the network has not taken its removal yet\n", keyIdText)
		return nil
	}
	cli.printf("key %s removed\n", keyIdText)
	return nil
}

// ur keys ls: the member's live presence keys, one a line, then its SSH keys.
func runUrKeysList(ctx context.Context, cli *urCli, options docopt.Opts) error {
	reply := &urPresenceKeysReply{}
	if err := cli.callDaemon(ctx, urMethodKeysList, &urNetworkParams{Network: urOptionString(options, "--network")}, false, reply); err != nil {
		return err
	}
	if len(reply.Keys) == 0 {
		cli.printf("no presence key\n")
	}
	for _, key := range reply.Keys {
		held := ""
		if key.Held {
			held = ", on this host"
		}
		cli.printf("%s  %s  registered by %s at %d, until %s%s\n", key.KeyId, key.Alg, key.RegisteringSidecarId, key.Position,
			time.UnixMilli(key.NotAfterMillis).UTC().Format(time.RFC3339), held)
	}
	for _, keyId := range reply.Adding {
		cli.printf("%s  waits for the network to take its registration\n", keyId)
	}
	for _, keyId := range reply.Removing {
		cli.printf("%s  waits for the network to take its removal\n", keyId)
	}
	printUrSshKeys(cli, reply.SshKeys)
	return nil
}

// ur login's offer (§16.6's first run row): where a key can be made on this host and it holds none of the member, the
// person is asked on /dev/tty to register one, so a single-device member need not rest on harness evidence. With no
// terminal, or no authenticator, nothing is offered.
func urOfferPresenceKey(ctx context.Context, cli *urCli, network string) error {
	reply := &urPresenceKeysReply{}
	if err := cli.callDaemon(ctx, urMethodKeysList, &urNetworkParams{Network: network}, false, reply); err != nil || !reply.Authenticator || reply.Reason != "" || 0 < len(reply.Adding) {
		return nil
	}
	for _, key := range reply.Keys {
		if key.Held {
			return nil
		}
	}
	confirmed, err := confirmOnTty(cli, "Register a presence key on this host, so approvals here need biometry, a passcode or a touch?")
	if err != nil || !confirmed {
		return nil
	}
	return urAddPresenceKey(ctx, cli, network)
}
