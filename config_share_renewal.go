// The renewal of a share's signer with nobody at the device (§17.9; decisions 1434, 1438; I-2). A share's signer runs 7
// days at most and one config generation, so that a device removed from the network loses the share soon; the device that
// took the share goes on renewing it while the share stands. That is the one change of a network's config that no person
// confirms, so it is held to that change alone, at the writer and again at every reader:
//
//	the writer      RenewShareSigner, which no edit is handed to: one share, one file. The file must stand in the newest
//	                base's head already, where a person's yes put it, so it creates no share and brings none back. The
//	                head the ref holds may differ from that base's in this file alone: with anybody's change waiting for
//	                its base, it signs nothing. It reads the newest log before each base it signs
//	the header      ProjectionHeader.share_renewal names the share and the hash of the file replaced
//	every reader    refuses such a base whose fold or rows moved, or that shrinks a repo's holders
//	                (bridge.VerifyBaseKeyless): api, the gates and keyless devices see without a head that no rule,
//	                member or device came with it
//	full readers    compare its head with the head of the base before and refuse one that differs in any other file; whose
//	                new certificate is by another ShareKey than the one it replaces, for another share or of an older
//	                generation; or whose own signer is not the device that filed the share's aliases, an admin's in the
//	                log right under this base
//	the other       its hosts take a signer only under the ShareKey they pinned when a person turned the share on, for 7
//	network         days at most, and serve the tables they pinned (bridge_share_open.go), whatever is renewed here. How
//	                long the share lasts is its grant in their own network's log, which nothing here reaches: a cert past
//	                that end opens nothing
//
// The mark binds what runs unattended, not a thief: whoever holds an admin's device can still sign an ordinary base, as
// that admin. On every leg, as config_base_changes.go.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The base says it renews a share's signer and changes something else, or this device may not renew this one.
	ErrConfigShareRenewal = errors.New("the base does more than renew a share")
	// Somebody's change, or a fold, has to be published first: nothing was signed or saved.
	ErrConfigShareRenewalWaits = errors.New("a share's renewal waits for a change that is not published yet")
)

// bridge/share/<share_id hex>, the path of a share's BridgeShareSigner in the accepting network's head.
func ConfigHeadBridgeSharePath(shareId Id) string {
	return ConfigHeadBridgeSharePrefix + hex.EncodeToString(shareId.Bytes())
}

// Refuses a head whose base, signed by signerId on state, says it renews a share's signer and is not that alone
// (ErrConfigShareRenewal). Nothing for a base that says no such thing. previousHead reads the head of the base before,
// without which nothing can be said: ErrConfigHeadUnavailable.
func configCheckShareRenewal(state *ConfigState, signerId Id, renewal *bridge.ConfigShareRenewal, head *ConfigHead, previousHead func() (*ConfigHead, error)) error {
	if renewal == nil {
		return nil
	}
	shareId, err := IdFromBytes(renewal.GetShareId())
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfigShareRenewal, err)
	}
	if previousHead == nil {
		return fmt.Errorf("%w: no reader of the head before a share's renewal", ErrConfigHeadUnavailable)
	}
	previous, err := previousHead()
	if err != nil || previous == nil {
		return fmt.Errorf("%w: the head before a share's renewal: %w", ErrConfigHeadUnavailable, errors.Join(err))
	}
	path := ConfigHeadBridgeSharePath(shareId)
	// everything else of the config is what it was, a file added, taken away or changed by one byte
	if held, err := head.withFileOf(path, previous); err != nil {
		return err
	} else if !held.sameFiles(previous) {
		return fmt.Errorf("%w: another file changed with it", ErrConfigShareRenewal)
	}
	if replaced := previous.recordSha256(path); len(replaced) == 0 || !bytes.Equal(replaced, renewal.GetReplacedFileSha256()) {
		return fmt.Errorf("%w: the config held no such signer of the share", ErrConfigShareRenewal)
	}
	before, err := configShareSignerTermsOf(previous, shareId)
	if err != nil {
		return err
	}
	after, err := configShareSignerTermsOf(head, shareId)
	if err != nil {
		return err
	}
	switch {
	case !bytes.Equal(after.shareKeySha256, before.shareKeySha256):
		return fmt.Errorf("%w: another ShareKey certified it", ErrConfigShareRenewal)
	case !slices.EqualFunc(after.vouchers, before.vouchers, func(a *bridge.BridgeShareVoucher, b *bridge.BridgeShareVoucher) bool { return proto.Equal(a, b) }):
		return fmt.Errorf("%w: the devices whose word on it counts changed", ErrConfigShareRenewal)
	case after.generation < before.generation:
		return fmt.Errorf("%w: a signer of generation %d after one of %d", ErrConfigShareRenewal, after.generation, before.generation)
	case bytes.Equal(after.signerPublicKey, before.signerPublicKey):
		return fmt.Errorf("%w: the signer is the one it replaces", ErrConfigShareRenewal)
	}
	holder, err := configShareHolder(head, shareId)
	if err != nil {
		return err
	}
	if holder != signerId {
		return fmt.Errorf("%w: %s did not take the share", ErrConfigShareRenewal, signerId)
	}
	// as the log stands under this very base, whatever its signer knew
	if _, gone := BridgeShareHolderRemoved(state, signerId); gone {
		return fmt.Errorf("%w: %s stands with no admin", ErrConfigShareRenewal, signerId)
	}
	return nil
}

// What a share's signer file certifies: by which ShareKey, for which generation, which signer.
type configShareSignerTerms struct {
	shareKeySha256  []byte
	generation      uint64
	signerPublicKey []byte
	// whose word on the share the network takes
	vouchers []*bridge.BridgeShareVoucher
}

// The terms of the share's signer in head, whose cert verifies under the ShareKey it carries: which ShareKey is the
// share's, the other network's hosts pinned, and here the file before says.
func configShareSignerTermsOf(head *ConfigHead, shareId Id) (*configShareSignerTerms, error) {
	fileBytes, err := head.fileBytes(ConfigHeadBridgeSharePath(shareId))
	if err != nil {
		return nil, err
	}
	refused := func(why string) (*configShareSignerTerms, error) {
		return nil, fmt.Errorf("%w: %s", ErrConfigShareRenewal, why)
	}
	file, signed, cert := &bridge.BridgeShareSigner{}, &bridge.Signed{}, &bridge.ShareCert{}
	switch {
	case fileBytes == nil:
		return refused("the config holds no signer of the share")
	case proto.Unmarshal(fileBytes, file) != nil || bridgeLedgerUnknownFields(file) || !bytes.Equal(file.GetShareId(), shareId.Bytes()) || file.GetConfigGeneration() == 0:
		return refused("the file is no signer of the share")
	case proto.Unmarshal(file.GetShareCert(), signed) != nil || proto.Unmarshal(signed.GetBody(), cert) != nil:
		return refused("the signer's certificate does not decode")
	}
	if err := bridge.VerifyStoredShareCert(file.GetShareCert(), &bridge.ShareCertCheck{
		ShareId: shareId.Bytes(), ShareKeySha256: signed.GetKeyId(), Generation: file.GetConfigGeneration(),
	}); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfigShareRenewal, err)
	}
	return &configShareSignerTerms{shareKeySha256: signed.GetKeyId(), generation: cert.GetConfigGeneration(), signerPublicKey: cert.GetSignerPublicKey(),
		vouchers: file.GetVouchers()}, nil
}

// The device that filed the share's aliases, as the head's ledger holds those in force, the zero id for none or for more
// than one device's.
func configShareHolder(head *ConfigHead, shareId Id) (Id, error) {
	rows, err := NewBridgeLedgerHeadRows(head, nil)
	if err != nil {
		return Id{}, fmt.Errorf("%w: %w", ErrConfigShareRenewal, err)
	}
	reader, err := rows.LedgerFile(ConfigHeadBridgeLedgerAliasesPath)
	if err != nil || reader == nil {
		return Id{}, err
	}
	defer reader.Close()
	holder := Id{}
	for {
		row, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return holder, nil
		}
		if err != nil {
			return Id{}, err
		}
		alias, ok := row.(*protocol.BridgeLedgerAliasRow)
		if !ok || alias.GetReleasedAt() != 0 || !bytes.Equal(alias.GetBody().GetShareId(), shareId.Bytes()) {
			continue
		}
		signer, err := IdFromBytes(alias.GetSigner())
		if err != nil {
			return Id{}, err
		}
		if holder != (Id{}) && holder != signer {
			return Id{}, nil
		}
		holder = signer
	}
}

// Publishes a base whose one change is the share's signer file, for the device that took the share, with nobody at it
// (the file's comment). Up to PublishAttemptCount tries, each over the newest log as api answers it: a device that slept
// signs nothing on what it knew before. Answers the base's pin. ErrConfigShareRenewalWaits where a change of somebody's
// waits for its base, ErrConfigShareRenewal where this device may not renew this share; nothing was signed for either.
func (self *ConfigWriter) RenewShareSigner(ctx context.Context, shareId Id, file []byte) (*bridge.AuthPin, error) {
	self.publishLock.Lock()
	defer self.publishLock.Unlock()
	var moved error
	for range max(self.settings.PublishAttemptCount, 1) {
		if err := self.args.Client.CatchUp(ctx); err != nil {
			return nil, err
		}
		pin, err := self.renewShareSigner(ctx, shareId, file)
		if err == nil {
			if _, err := self.args.Client.WaitFor(ctx, pin.GetVersion()); err != nil {
				return pin, err
			}
			return pin, nil
		}
		if !errors.Is(err, ErrConfigTipMoved) {
			return nil, err
		}
		moved = err
	}
	return nil, fmt.Errorf("%w: %w", ErrConfigWriterGaveUp, moved)
}

// One try of RenewShareSigner at the client's tip.
func (self *ConfigWriter) renewShareSigner(ctx context.Context, shareId Id, file []byte) (*bridge.AuthPin, error) {
	client := self.args.Client
	state := client.State()
	if state == nil {
		return nil, ErrConfigWriterNotWriter
	}
	if fork := client.Fork(); fork != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfigWriterNotWriter, fork)
	}
	if err := configCheckBaseWriter(state, self.args.SidecarId); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfigWriterNotWriter, err)
	}
	base := state.Base()
	if base == nil {
		return nil, fmt.Errorf("%w: no base yet", ErrConfigShareRenewalWaits)
	}
	if configTailMax < state.n-base.GetFoldedThrough() {
		return nil, fmt.Errorf("%w: the log needs a fold at %d", ErrConfigShareRenewalWaits, state.n)
	}
	published, err := client.args.Heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil {
		return nil, err
	}
	head, version, chain, err := self.args.Heads.CurrentConfigHead(ctx)
	if err != nil {
		return nil, err
	}
	if published == nil || head == nil || version < base.GetConfigVersion() {
		return nil, fmt.Errorf("%w: the config repo holds version %d, the newest base names %d", ErrConfigHeadConflict, version, base.GetConfigVersion())
	}
	path := ConfigHeadBridgeSharePath(shareId)
	replaced := published.recordSha256(path)
	if len(replaced) == 0 {
		return nil, fmt.Errorf("%w: no person's yes put this share in the config", ErrConfigShareRenewal)
	}
	// what the ref holds past the base may be an earlier try of this renewal, whose base got lost
	if held, err := head.withFileOf(path, published); err != nil {
		return nil, err
	} else if !held.sameFiles(published) {
		return nil, ErrConfigShareRenewalWaits
	}
	next, err := head.WithFile(path, file)
	if err != nil {
		return nil, err
	}
	renewal := &bridge.ConfigShareRenewal{ShareId: shareId.Bytes(), ReplacedFileSha256: replaced}
	if err := configCheckHeadChanges(state, self.args.SidecarId, next); err != nil {
		return nil, err
	}
	if err := configCheckShareRenewal(state, self.args.SidecarId, renewal, next, func() (*ConfigHead, error) { return published, nil }); err != nil {
		return nil, err
	}
	rows, err := func() ([]byte, error) {
		client.followLock.Lock()
		defer client.followLock.Unlock()
		log := client.configLog.Load()
		if log == nil || log.State().n != state.n {
			return nil, fmt.Errorf("%w: the log moved past %d while the renewal was planned", ErrConfigTipMoved, state.n)
		}
		rows, held := log.baseRows[[32]byte(base.GetRowsSha256())]
		if !held {
			return nil, fmt.Errorf("%w: the newest base's rows are not kept here", ErrConfigShareRenewalWaits)
		}
		return rows, nil
	}()
	if err != nil {
		return nil, err
	}
	if !next.sameFiles(head) {
		push, err := self.args.Heads.PrepareConfigHead(ctx, next, version)
		if err != nil {
			return nil, err
		}
		if !push.extends(version, chain) {
			return nil, fmt.Errorf("%w: the prepared push does not extend the head read", ErrConfigHeadConflict)
		}
		if err := self.args.Heads.CommitConfigHead(ctx, push); err != nil {
			return nil, err
		}
		version, chain = push.Version, push.Chain
	}
	pushes, err := self.args.Heads.ConfigHeadPushes(ctx, base.GetConfigVersion(), version)
	if err != nil {
		return nil, err
	}
	signedHeader, err := self.signBase(&configWriterPlan{
		previousN: base.GetVersion(), foldedThrough: base.GetFoldedThrough(), head: next, configVersion: version, headChain: chain,
		pushes: pushes, rows: rows, threshold: state.threshold, renewal: renewal, tipN: state.n, tipChain: state.chain,
	})
	if err != nil {
		return nil, err
	}
	return self.args.Publisher.PublishConfigBase(ctx, &ConfigBasePublish{SignedHeader: signedHeader, Rows: rows, ConfigPushes: pushes})
}
