// ur keys add-ssh (§16.6's register row; owner decision 821; §2.6's Algorithms), cmd_keys.go's other part:
//
//	ur keys add-ssh <path>  one OpenSSH public key file, read here and shown by its SHA256 fingerprint, then, after
//	                        the person's yes on /dev/tty, never through MCP or a hook, its KeyRegister{alg, purpose:
//	                        sshsig} signed by the daemon (Sidecar.RegisterSshKey), which reads the file's text again
//
// It takes ssh-rsa of 3,072 bits or more and ssh-ed25519, whose SSHSIG rests on a 256-bit curve alone, which the
// question, the registration's line and ur keys ls each say. OpenSSH's ML-DSA-44 with Ed25519 composite is refused,
// saying that Go's crypto/ssh cannot read it, and so is every other key type (sidecar.ParseSshSigningKey). Only a
// public key file is read: a private key file is refused and its bytes go nowhere, so the private key never reaches
// ur. The deciding method is a Confirm method, so only a confirmed control call reaches it.

package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The control method ur keys add-ssh calls.
const urMethodKeysAddSsh = "keys.add_ssh"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urKeysSshMethods)
}

// What the SSH key methods act on: a target hosting a Sidecar, of the network a call names (namedSidecar).
type urKeysSshTarget interface {
	// The member's live sshsig keys.
	sshKeys(network string) ([]*sidecar.SidecarSshKey, error)
	// The new key of call, which the person confirmed, from its public key file's text.
	addSshKey(ctx context.Context, network string, call *sidecar.DaemonCall, publicKeyFile []byte) (*sidecar.SidecarSshKey, error)
}

func (self *urDaemonNetwork) sshKeys(network string) ([]*sidecar.SidecarSshKey, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	return running.SshKeys()
}

func (self *urDaemonNetwork) addSshKey(ctx context.Context, network string, call *sidecar.DaemonCall, publicKeyFile []byte) (*sidecar.SidecarSshKey, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	return running.RegisterSshKey(ctx, publicKeyFile, sidecar.SidecarActConfirmed, urPresenceCheckOfCall(ctx, call, self.daemon.PresencePrompt(running)))
}

// One SSH key as keys.list and keys.add_ssh answer it: ids, its fingerprint, positions and times.
type urSshKeyItem struct {
	KeyId                string     `json:"key_id"`
	Alg                  string     `json:"alg"`
	Fingerprint          string     `json:"fingerprint"`
	RegisteringSidecarId sidecar.Id `json:"registering_sidecar_id"`
	Position             uint64     `json:"position"`
	NotAfterMillis       int64      `json:"not_after_millis"`
	// §2.6: an ssh-ed25519 key's SSHSIG rests on a 256-bit curve alone
	RestsOn256BitCurve bool `json:"rests_on_256_bit_curve,omitempty"`
}

// keys.add_ssh's reply.
type urSshKeyAdded struct {
	*urSshKeyItem
	// signed and kept, and not yet in the network's log
	Pending bool `json:"pending,omitempty"`
}

// keys.add_ssh's params: the public key file's text, as ur read it.
type urKeysAddSshParams struct {
	// The daemon's network, where it hosts several. Empty for the only one hosted.
	Network       string `json:"network,omitempty"`
	PublicKeyFile string `json:"public_key_file"`
}

// A key as keys.list and keys.add_ssh answer it.
func urSshKeyItemOf(key *sidecar.SidecarSshKey) *urSshKeyItem {
	return &urSshKeyItem{
		KeyId:                hex.EncodeToString(key.KeyId),
		Alg:                  key.Alg.String(),
		Fingerprint:          key.Fingerprint,
		RegisteringSidecarId: key.RegisteringSidecarId,
		Position:             key.Position,
		NotAfterMillis:       key.NotAfter.UnixMilli(),
		RestsOn256BitCurve:   key.RestsOn256BitCurve,
	}
}

// What a line showing an SSH key adds for one whose SSHSIG rests on a 256-bit curve alone (§2.6).
func urSshKeyCurveNote(restsOn256BitCurve bool) string {
	if restsOn256BitCurve {
		return ", its SSHSIG resting on a 256-bit curve"
	}
	return ""
}

// The SSH key methods over target, when it hosts a Sidecar.
func urKeysSshMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	keys, ok := target.(urKeysSshTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodKeysAddSsh,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urKeysAddSshParams{}
				if err := decodeUrParams(call, params); err != nil || params.PublicKeyFile == "" {
					return nil, errors.New("an SSH key's registration takes its public key file's text")
				}
				key, err := keys.addSshKey(ctx, params.Network, call, []byte(params.PublicKeyFile))
				pending := errors.Is(err, sidecar.ErrSidecarActPending)
				if key == nil || err != nil && !pending {
					return nil, err
				}
				return &urSshKeyAdded{urSshKeyItem: urSshKeyItemOf(key), Pending: pending}, nil
			},
		},
	}
}

// The public key file at path, at most sidecar.SshKeyFileMaxByteCount bytes.
func readUrSshKeyFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, sidecar.SshKeyFileMaxByteCount+1))
	if err != nil {
		return nil, err
	}
	if sidecar.SshKeyFileMaxByteCount < len(data) {
		clear(data)
		return nil, fmt.Errorf("%s holds more than one public key's %d bytes", path, sidecar.SshKeyFileMaxByteCount)
	}
	return data, nil
}

// ur keys add-ssh <path>: the key read and shown, and after the person's yes on /dev/tty, its KeyRegister.
func runUrKeysAddSsh(ctx context.Context, cli *urCli, options docopt.Opts) error {
	path, _ := options.String("<path>")
	if path == "" {
		return errors.New("ur keys add-ssh takes an OpenSSH public key file")
	}
	file, err := readUrSshKeyFile(path)
	if err != nil {
		return err
	}
	key, err := sidecar.ParseSshSigningKey(file)
	if err != nil {
		// a private key file's bytes go no further than this read
		clear(file)
		return err
	}
	question := fmt.Sprintf("Register %s %s (%d bits)%s as this member's SSH signing key?",
		key.Alg, key.Fingerprint, key.BitCount, urSshKeyCurveNote(key.RestsOn256BitCurve()))
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	item := &urSshKeyAdded{urSshKeyItem: &urSshKeyItem{}}
	if err := cli.callDaemonWithin(ctx, urPresenceCheckTimeout()+cli.settings.CallTimeout, urMethodKeysAddSsh, &urKeysAddSshParams{Network: urOptionString(options, "--network"), PublicKeyFile: string(file)}, true, item); err != nil {
		return err
	}
	if item.Pending {
		cli.printf("ssh key %s signed, %s, %s; the network has not taken its registration yet\n", item.KeyId, item.Alg, item.Fingerprint)
		return nil
	}
	cli.printf("ssh key %s registered, %s, %s%s\n", item.KeyId, item.Alg, item.Fingerprint, urSshKeyCurveNote(item.RestsOn256BitCurve))
	return nil
}

// ur keys ls's SSH lines, one a key.
func printUrSshKeys(cli *urCli, keys []*urSshKeyItem) {
	for _, key := range keys {
		cli.printf("%s  %s  %s  registered by %s at %d, until %s%s\n", key.KeyId, key.Alg, key.Fingerprint, key.RegisteringSidecarId,
			key.Position, time.UnixMilli(key.NotAfterMillis).UTC().Format(time.RFC3339), urSshKeyCurveNote(key.RestsOn256BitCurve))
	}
}
