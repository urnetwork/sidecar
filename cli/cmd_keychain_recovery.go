// ur keychain recovery-rotate [--compromise] (§5.9's Recovery code, D-CORE-10, D-CORE-13, CORE-M2-05): draws a new
// recovery code for this device's member, has the daemon sign its RecoveryBind or RecoveryRebind once the person
// confirms on /dev/tty, and shows the code's 12 words on the terminal, once. ur draws the code and derives its keys
// itself: the daemon is asked for what the genesis_sig signs (keychain.recovery_anchor) and handed only the two
// public keys and that signature (keychain.recovery_bind, a Confirm method), so no word, code or private key
// crosses the control socket, reaches the daemon, stdout or a file. The words are written to the terminal only after
// the daemon signed the binding, since a code whose binding was refused binds nothing.
//
// Afterwards the old code admits nothing and gets no new wrap, and opens only what was wrapped to it before, which
// the command says with §5.9's backup rule. With --compromise the rebind's reason makes each repo's next rotation a
// remove rotation with a path epoch (§10.8), and the command lists the member's devices to review, this one, the
// rebind's signer, last (g0-recheck-2-compromise-rebind-backups #1): each is revoked with ur devices revoke
// --compromise, which is CORE-M3-04's.

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The control methods ur keychain recovery-rotate calls.
const (
	urMethodKeychainRecoveryAnchor = "keychain.recovery_anchor"
	urMethodKeychainRecoveryBind   = "keychain.recovery_bind"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urKeychainRecoveryMethods)
}

// What the recovery methods act on: a daemon target that runs a Sidecar. network is the one a call names (namedSidecar).
type urKeychainRecoveryTarget interface {
	recoveryAnchor(network string) (sidecar.Id, []byte, error)
	bindRecovery(ctx context.Context, network string, binding *sidecar.RecoveryBinding, compromise bool) (*sidecar.RecoveryRotation, error)
}

func (self *urDaemonNetwork) recoveryAnchor(network string) (sidecar.Id, []byte, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return sidecar.Id{}, nil, err
	}
	return running.RecoveryAnchor()
}

// A confirmed control call, the person having answered on /dev/tty. The daemon's presence prompt is §16's, so a
// binding the log covers is refused until it lands, never signed without the check.
func (self *urDaemonNetwork) bindRecovery(ctx context.Context, network string, binding *sidecar.RecoveryBinding, compromise bool) (*sidecar.RecoveryRotation, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	rotation, err := running.BindRecovery(ctx, binding, compromise, sidecar.SidecarActConfirmed, nil)
	if errors.Is(err, sidecar.ErrSidecarActPending) {
		return rotation, nil
	}
	return rotation, err
}

// keychain.recovery_anchor's reply: public values.
type urRecoveryAnchorReply struct {
	NetworkId     sidecar.Id `json:"network_id"`
	GenesisSha256 []byte     `json:"genesis_sha256"`
	// D-CORE-25: this device is an island's first and its member has no binding in the island's log, so ur offers to
	// bind the member's existing code before drawing a new one (Sidecar.IslandRecoveryBindOffer).
	OfferIslandBind bool `json:"offer_island_bind,omitempty"`
}

// A daemon target that answers D-CORE-25's offer; one that does not offers nothing.
type urIslandRecoveryTarget interface {
	islandRecoveryBindOffer(network string) (bool, error)
}

func (self *urDaemonNetwork) islandRecoveryBindOffer(network string) (bool, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return false, err
	}
	return running.IslandRecoveryBindOffer()
}

// keychain.recovery_bind's params: a binding's public half.
type urRecoveryBindParams struct {
	// The daemon's network, where it hosts several, whose anchor GenesisSig signs. Empty for the only one hosted.
	Network          string `json:"network,omitempty"`
	SigningPublicKey []byte `json:"signing_public_key"`
	XwingPublicKey   []byte `json:"xwing_public_key"`
	GenesisSig       []byte `json:"genesis_sig"`
	Compromise       bool   `json:"compromise,omitempty"`
}

// One of the member's devices, as keychain.recovery_bind's reply lists them.
type urRecoveryDevice struct {
	SidecarId sidecar.Id `json:"sidecar_id"`
	This      bool       `json:"this,omitempty"`
	State     string     `json:"state"`
}

// keychain.recovery_bind's reply: ids and positions, never a secret.
type urRecoveryBindReply struct {
	KeySha256         []byte              `json:"key_sha256"`
	PreviousKeySha256 []byte              `json:"previous_key_sha256,omitempty"`
	Position          uint64              `json:"position,omitempty"`
	ProposalId        []byte              `json:"proposal_id,omitempty"`
	Pending           bool                `json:"pending,omitempty"`
	RewrapPending     bool                `json:"rewrap_pending,omitempty"`
	Devices           []*urRecoveryDevice `json:"devices,omitempty"`
}

// The recovery methods over target, when it runs a Sidecar.
func urKeychainRecoveryMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	recovery, ok := target.(urKeychainRecoveryTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodKeychainRecoveryAnchor,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urNetworkParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				networkId, genesisSha256, err := recovery.recoveryAnchor(params.Network)
				if err != nil {
					return nil, err
				}
				reply := &urRecoveryAnchorReply{NetworkId: networkId, GenesisSha256: genesisSha256}
				if island, ok := target.(urIslandRecoveryTarget); ok {
					// an offer that cannot be judged now is no offer: the person can run ur keychain recovery-bind later
					reply.OfferIslandBind, _ = island.islandRecoveryBindOffer(params.Network)
				}
				return reply, nil
			},
		},
		{
			Name:    urMethodKeychainRecoveryBind,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urRecoveryBindParams{}
				if err := decodeUrParams(call, params); err != nil || len(params.SigningPublicKey) == 0 {
					return nil, errors.New("a recovery binding takes its two public keys and its genesis signature")
				}
				rotation, err := recovery.bindRecovery(ctx, params.Network, &sidecar.RecoveryBinding{
					SigningPublicKey: params.SigningPublicKey,
					XwingPublicKey:   params.XwingPublicKey,
					GenesisSig:       params.GenesisSig,
				}, params.Compromise)
				if err != nil {
					return nil, err
				}
				reply := &urRecoveryBindReply{
					KeySha256:         rotation.KeySha256,
					PreviousKeySha256: rotation.PreviousKeySha256,
					ProposalId:        rotation.ProposalId,
					Pending:           rotation.Pending,
					RewrapPending:     rotation.RewrapPending,
				}
				if rotation.Entry != nil {
					reply.Position = rotation.Entry.GetVersion()
				}
				for _, device := range rotation.Devices {
					reply.Devices = append(reply.Devices, &urRecoveryDevice{SidecarId: device.SidecarId, This: device.This, State: device.State})
				}
				return reply, nil
			},
		},
	}
}

// Draws the code, has the daemon sign its binding on a yes, and shows the words on the terminal.
func runUrKeychainRecoveryRotate(ctx context.Context, cli *urCli, options docopt.Opts) error {
	compromise, _ := options.Bool("--compromise")
	network := urOptionString(options, "--network")
	anchor := &urRecoveryAnchorReply{}
	if err := cli.callDaemon(ctx, urMethodKeychainRecoveryAnchor, &urNetworkParams{Network: network}, false, anchor); err != nil {
		return err
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	fmt.Fprintf(tty, "This replaces your recovery code for this network. The old code will admit no new device and open nothing new.\n"+
		"Where a compromise revocation voided your code, you have none in effect until this one lands.\n%s\n", sidecar.RecoveryBackupRule)
	if compromise {
		fmt.Fprintf(tty, "As a compromise rotation, every repo you read re-keys at its next rotation, and you should then revoke each device the old code's holder may have reached.\n")
	}
	tty.Close()
	confirmed, err := confirmOnTty(cli, "rotate the recovery code?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}

	code, err := sidecar.NewRecoveryCode(rand.Reader)
	if err != nil {
		return err
	}
	words, err := code.Words()
	if err != nil {
		code.Erase()
		return err
	}
	keys, err := code.Keys()
	if err != nil {
		return err
	}
	genesisSig, err := keys.SignGenesis(anchor.NetworkId, anchor.GenesisSha256)
	params := &urRecoveryBindParams{
		Network:          network,
		SigningPublicKey: keys.SigningPublicKey(),
		XwingPublicKey:   keys.XwingPublicKey(),
		GenesisSig:       genesisSig,
		Compromise:       compromise,
	}
	keys.Erase()
	if err != nil {
		return err
	}
	reply := &urRecoveryBindReply{}
	if err := cli.callDaemon(ctx, urMethodKeychainRecoveryBind, params, true, reply); err != nil {
		// nothing was signed: the code binds nothing and is not shown
		return err
	}

	tty, err = cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	fmt.Fprintf(tty, "Your new recovery code, shown this once. Write it down and keep it apart from this device:\n\n")
	for row := 0; row < len(words); row += 4 {
		fmt.Fprintf(tty, "  %s\n", strings.Join(words[row:min(row+4, len(words))], " "))
	}
	fmt.Fprintf(tty, "\n")
	// a first code and one bound after a void replace none (QD-1034): there is no old code to keep
	keep := " Keep the old code until"
	if len(reply.PreviousKeySha256) == 0 {
		keep = " It replaces no code: you have none in effect until"
	}
	switch {
	case len(reply.ProposalId) != 0:
		fmt.Fprintf(tty, "The binding waits for another admin's cosign: ur approve %x on their device.%s it completes.\n", reply.ProposalId, keep)
		proposalId := hex.EncodeToString(reply.ProposalId)
		if waits := urOwnProposal(ctx, cli, network, func(item *urApprovalItem) bool { return item.ProposalId == proposalId }); waits != nil {
			fmt.Fprintln(tty, sidecar.HarnessSanitizeLine(waits.Text))
		}
	case reply.Pending:
		fmt.Fprintf(tty, "The binding is signed and its post is still going.%s ur status shows it landed.\n", keep)
	default:
		fmt.Fprintf(tty, "The binding landed at position %d.\n", reply.Position)
	}
	if compromise {
		fmt.Fprintf(tty, "Review each device of yours and revoke any the old code's holder may have reached, this device last, from a replacement:\n")
		for _, device := range reply.Devices {
			if !device.This {
				fmt.Fprintf(tty, "  ur devices revoke %s --compromise    (%s)\n", device.SidecarId, device.State)
			}
		}
	}
	if reply.RewrapPending || reply.Pending || len(reply.ProposalId) != 0 {
		fmt.Fprintln(tty, "Existing repo keys are still being wrapped for this code.")
		if len(reply.PreviousKeySha256) != 0 {
			fmt.Fprintln(tty, "Keep your previous code until the wraps complete.")
		}
		cli.printf("recovery code change pending\n")
	} else {
		cli.printf("recovery code rotated\n")
	}
	return nil
}

// ur keychain recovery-bind (D-CORE-25, §5.9's Recovery code on Community): binds the member's existing recovery code
// of this network in this island's log. ur reads the 12 words from /dev/tty with echo off, as ur login --recover does,
// derives the same two keys, signs this island's genesis_sig itself, erases the code and keys, and hands the daemon
// only the public keys and that signature (keychain.recovery_bind, a Confirm method), which signs the island's
// RecoveryBind. No word is ever shown or sent, so one code serves every island of the network.
func runUrKeychainRecoveryBind(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	anchor := &urRecoveryAnchorReply{}
	if err := cli.callDaemon(ctx, urMethodKeychainRecoveryAnchor, &urNetworkParams{Network: network}, false, anchor); err != nil {
		return err
	}
	return bindExistingRecoveryCode(ctx, cli, network, anchor)
}

// Reads the code, signs the anchor's genesis_sig with its keys and has the daemon sign the binding, in the network the
// anchor was read of.
func bindExistingRecoveryCode(ctx context.Context, cli *urCli, network string, anchor *urRecoveryAnchorReply) error {
	text, err := readRecoveryCodeFromTty(cli)
	if err != nil {
		return err
	}
	code, err := sidecar.ParseRecoveryCode(string(text))
	clear(text)
	if err != nil {
		return err
	}
	keys, err := code.Keys()
	if err != nil {
		return err
	}
	genesisSig, err := keys.SignGenesis(anchor.NetworkId, anchor.GenesisSha256)
	params := &urRecoveryBindParams{
		Network:          network,
		SigningPublicKey: keys.SigningPublicKey(),
		XwingPublicKey:   keys.XwingPublicKey(),
		GenesisSig:       genesisSig,
	}
	keys.Erase()
	if err != nil {
		return err
	}
	reply := &urRecoveryBindReply{}
	if err := cli.callDaemon(ctx, urMethodKeychainRecoveryBind, params, true, reply); err != nil {
		return err
	}
	switch {
	case len(reply.ProposalId) != 0:
		cli.printf("recovery code binding waits for a cosign: ur approve %x\n", reply.ProposalId)
		urPrintProposalWaits(ctx, cli, network, hex.EncodeToString(reply.ProposalId))
	case reply.Pending || reply.RewrapPending:
		cli.printf("recovery code bound, pending\n")
	default:
		cli.printf("recovery code bound at position %d\n", reply.Position)
	}
	return nil
}

// D-CORE-25's offer at ur login, before any new code: where the daemon says this device is an island's first and its
// member has no binding there, asks on /dev/tty whether to bind the member's existing code. A daemon that does not
// answer the anchor yet (no Genesis anchored) offers nothing; ur keychain recovery-bind runs it later.
func offerIslandRecoveryBind(ctx context.Context, cli *urCli, network string) error {
	anchor := &urRecoveryAnchorReply{}
	if err := cli.callDaemon(ctx, urMethodKeychainRecoveryAnchor, &urNetworkParams{Network: network}, false, anchor); err != nil || !anchor.OfferIslandBind {
		return nil
	}
	tty, err := cli.openTty()
	if err != nil {
		return nil
	}
	fmt.Fprintf(tty, "This device keeps its own store for this network, whose log holds no recovery code of yours.\n"+
		"If you already have this network's 12-word recovery code, bind it here so one code serves every device.\n")
	tty.Close()
	confirmed, err := confirmOnTty(cli, "bind your existing recovery code?")
	if err != nil || !confirmed {
		cli.printf("no recovery code bound here: ur keychain recovery-bind binds an existing one, ur keychain recovery-rotate makes a new one\n")
		return nil
	}
	return bindExistingRecoveryCode(ctx, cli, network, anchor)
}
