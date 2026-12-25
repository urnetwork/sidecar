//go:build !ios_extension && !sidecar_http && !js

// The only block data a receiver gets (§15.9.2, D-BW-5). The repo is
// member-owned. A reader needs its device's own ReaderKey even when it
// holds the repo key, so an audit read never opens the set.
package sidecar

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const mailBlockFile = "block.json"
const mailBlockPurpose = "mail/block.json"

// An authenticated ciphertext and a separately sealed content key for each receiver. Mark says to the owner's devices, and
// to nobody else, what the set was made of (mailBlockMark).
type mailBlockEnvelope struct {
	Readers DeviceSealedSecret `json:"readers"`
	Data    []byte             `json:"data"`
	Mark    []byte             `json:"mark,omitempty"`
}

// A padded set can exceed 128 KiB. Seal its one random content key to
// each receiver, keeping just one authenticated copy of the tags.
func mailBlockCipher(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// One intended device and the signed encryption key it serves now.
type mailBlockReader struct {
	device Id
	key    *GkmReaderKey
}

// Those of receivers that serve a ReaderKey a set may be sealed to. One that was away for longer than its key lasts has
// none until it is back, and is left out until then. A new ReaderKey must cause a new envelope even with unchanged sender
// tags.
func mailBlockReaders(ctx context.Context, sealer *DeviceSealer, repo Id, receivers []Id, now time.Time) ([]mailBlockReader, error) {
	if len(receivers) > sealer.settings.EntryMaxCount {
		return nil, errMailBlockInvalid
	}
	var readers []mailBlockReader
	var served []*bridge.Signed
	if len(receivers) != 0 {
		var err error
		served, err = sealer.host.servedReaderKeys(ctx, repo, receivers)
		if err != nil {
			return nil, err
		}
	}
	if len(served) != len(receivers) {
		return nil, ErrDeviceSealNoReaderKey
	}
	for i, device := range receivers {
		if served[i] == nil || len(served[i].GetBody()) == 0 {
			continue
		}
		identity, err := sealer.host.identityKey(device)
		if err != nil {
			return nil, err
		}
		if len(identity) == 0 {
			return nil, ErrDeviceSealNoReaderKey
		}
		reader, err := CheckGkmReaderKey(served[i], device, identity, now.UnixMilli())
		if errors.Is(err, ErrGkmKeyMissing) {
			continue
		}
		if err != nil {
			return nil, err
		}
		readers = append(readers, mailBlockReader{device: device, key: reader})
	}
	return readers, nil
}

// The mark a set carries of the digest it was made of, under the receipt's MarkKey. A receiver holds the block key, and
// so could try the digest itself on the padded tags and learn how many are real; it never holds this key.
func mailBlockMark(markKey []byte, digest []byte) []byte {
	mark := hmac.New(sha256.New, markKey)
	mark.Write(digest)
	return mark.Sum(nil)
}

// Whether the standing file holds the set of digest, whichever of the owner's devices wrote it.
func mailBlockStands(content []byte, markKey []byte, digest []byte) bool {
	var sealed mailBlockEnvelope
	return len(markKey) == mailBlockKeySize && json.Unmarshal(content, &sealed) == nil && hmac.Equal(sealed.Mark, mailBlockMark(markKey, digest))
}

// Binds the padded set to this repo and its current receivers, with its mark.
func mailBlockSeal(sealer *DeviceSealer, repo Id, set *mailBlockSet, readers []mailBlockReader, mark []byte) ([]byte, error) {
	if !set.valid() {
		return nil, errMailBlockInvalid
	}
	content, err := json.Marshal(set)
	if err != nil {
		return nil, err
	}
	defer clear(content)
	key := make([]byte, 32)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	box, err := mailBlockCipher(key)
	if err != nil {
		return nil, err
	}
	sealed := mailBlockEnvelope{
		Readers: DeviceSealedSecret{Purpose: mailBlockPurpose, Platform: DeviceSealPlatformAny},
		Data:    box.Seal(nil, nil, content, repo[:]),
		Mark:    mark,
	}
	for _, target := range readers {
		reader := target.key
		entry, err := sealer.sealEntry(repo, mailBlockPurpose, target.device, reader.PublicKey, reader.KeySha256, reader.Body.GetNotAfter(), key)
		if err != nil {
			return nil, err
		}
		sealed.Readers.putEntry(entry)
	}
	return json.Marshal(sealed)
}

// Verifies the device entry, ciphertext and expected mailbox before use.
func mailBlockOpen(settings *MailBlockSettings, sealer *DeviceSealer, device, repo, mailbox Id, content []byte) (*mailBlockSet, error) {
	var sealed mailBlockEnvelope
	if !settings.valid() || len(content) > settings.FileMaxByteCount || json.Unmarshal(content, &sealed) != nil || sealed.Readers.Purpose != mailBlockPurpose || sealed.Readers.check(sealer.settings) != nil {
		return nil, errMailBlockInvalid
	}
	entry := sealed.Readers.Entry(device)
	if entry == nil {
		return nil, ErrDeviceSealNoEntry
	}
	key, err := sealer.openEntry(repo, mailBlockPurpose, entry)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	if len(key) != mailBlockKeySize {
		return nil, errMailBlockInvalid
	}
	box, err := mailBlockCipher(key)
	if err != nil {
		return nil, err
	}
	data, err := box.Open(nil, nil, sealed.Data, repo[:])
	if err != nil {
		return nil, errMailBlockInvalid
	}
	defer clear(data)
	set := mailBlockSet{settings: settings}
	if json.Unmarshal(data, &set) != nil || !set.valid() || set.Mailbox != mailbox {
		return nil, errMailBlockInvalid
	}
	return &set, nil
}

// Reserve one random repo id at the mailbox holder before any device
// files its creation. The receipt is owner-only. It detects a changed
// receiver set even when a departed receiver no longer has a live share.
type mailBlockPublication struct {
	Repo      Id     `json:"repo"`
	Receivers []Id   `json:"receivers"`
	Digest    []byte `json:"digest"`
	KeyDigest []byte `json:"key_digest"`
	Version   uint64 `json:"version"`
	// the key of the marks on the repo's sets, which only the owner's devices hold
	MarkKey []byte `json:"mark_key,omitempty"`
	// the one of her devices that files the repo's shares now, and until when the others leave them to it
	SharesBy    Id    `json:"shares_by,omitzero"`
	SharesUntil int64 `json:"shares_until,omitempty"`
	version     uint64
}

// The mailbox's private receipt for the one receiver repo.
func mailBlockPublicationPath() string { return mailShardedPath(mailVaultFamily, "block-ref") }

// Reads the receipt and reserves a repo id at the holder on first use.
func (self *MailVault) blockPublication(ctx context.Context, create bool) (*mailBlockPublication, error) {
	if err := self.consented(); err != nil {
		return nil, err
	}
	holder := mailStoreHolderOf(self.store)
	path := mailBlockPublicationPath()
	content, version, err := holder.readAtHolder(ctx, path, self.settings.EntryMaxByteCount)
	if errors.Is(err, ErrEvsPathAbsent) {
		if !create {
			return nil, nil
		}
		record := &mailBlockPublication{Repo: NewEvsRepoId()}
		if err := record.save(ctx, self); err != nil {
			if mailStoreConflictOn(err, path) {
				return self.blockPublication(ctx, false)
			}
			return nil, err
		}
		return record, nil
	}
	if err != nil {
		return nil, err
	}
	var record mailBlockPublication
	if json.Unmarshal(content, &record) != nil || record.Repo == (Id{}) {
		return nil, errMailBlockInvalid
	}
	record.version = version
	return &record, nil
}

// Commits the publication receipt only if its previous version still stands.
func (self *mailBlockPublication) save(ctx context.Context, vault *MailVault) error {
	if err := vault.consented(); err != nil {
		return err
	}
	data, err := json.Marshal(self)
	if err != nil {
		return err
	}
	versions, err := mailStoreHolderOf(vault.store).writeAtHolder(ctx, []*mailStoreWrite{{Path: mailBlockPublicationPath(), Content: data, IfVersion: self.version}})
	if err != nil {
		return err
	}
	self.version = versions[0]
	return nil
}

// Whether one of her devices has read the receipt's repo: it keeps the marks' key before it writes the first set there, and
// a receipt from before the marks says the version of a set that stood.
func (self *mailBlockPublication) repoRead() bool {
	return self.Version != 0 || len(self.MarkKey) != 0
}

// Answers err, what making or reading the set's repo ended with. Where the repo of the receipt's id is never made, since
// the device that filed it was removed before that or another creator holds the id, the receipt takes another id first,
// and the publish goes again (publishMailBlockBook): every one of her devices would else fail on the first for good. Of
// two that find so at once, one writes the receipt and the other goes again on its id. A repo that one of her devices has
// read was made: evs lost it, as with its site, until a device that mirrors it brings it back, and it keeps its id. The sets
// of another repo would begin at version 1, which no receiver takes over the one it holds.
func (self *mailBlockPublication) renewRepo(ctx context.Context, vault *MailVault, err error) error {
	if !errors.Is(err, errDeviceSealRepoAbandoned) && !IsEvsRepoPlaced(err) || self.repoRead() {
		return err
	}
	self.Repo, self.SharesBy, self.SharesUntil = NewEvsRepoId(), Id{}, 0
	if saveErr := self.save(ctx, vault); saveErr != nil {
		return saveErr
	}
	return fmt.Errorf("%w: the block set takes another repo: %w", errDeviceSealConflict, err)
}

// The device cannot tell yet which devices receive the mailbox's mail.
var errMailReceiversUnknown = fmt.Errorf("%w: the mail indexers are not all known yet", ErrMailUnbound)

// The serving devices for this member at the current verified policy and storage state.
func (self *MailClient) blockReceivers(binding *MailBinding, state *AclState, member Id) ([]Id, error) {
	if binding.Config == nil {
		return nil, fmt.Errorf("%w: no config is bound yet", ErrMailUnbound)
	}
	config, err := binding.Config()
	if err != nil {
		return nil, err
	}
	selected, known := MailDesignatedReceivers(config, binding.IndexerServices)
	// a network store's holder is the one receiver (D-MAIL-17), and its designation may name the store and no service
	if storage := self.storageState(); !known && (storage == nil || storage.Mode != string(StorageModeNetwork)) {
		return nil, errMailReceiversUnknown
	}
	network := mailNetworkIndexers(config, selected)
	enclave := self.enclaveReceivers(config, binding.IndexerServices)
	storage := self.storageState()
	var devices []Id
	for i := range state.sidecars {
		device := &state.sidecars[i]
		if !device.valid || device.revoked || device.parked || device.suspended || device.ephemeral {
			continue
		}
		if storage != nil && storage.Mode == string(StorageModeNetwork) {
			if storage.HolderId == nil || device.id != *storage.HolderId {
				continue
			}
		} else {
			if !state.MayListen(AclSidecarSubject(device.id), AclSocketName{PublicName: aclMailReceiverName}, self.clock.Now()).Allowed {
				continue
			}
			if !slices.Contains(enclave, device.id) && (!MailReceiverEligible(config, device.id, binding.IndexerServices) ||
				(!state.ConsentedFor(device.id, member) && !slices.Contains(network, device.id))) {
				continue
			}
		}
		devices = append(devices, device.id)
	}
	slices.SortFunc(devices, Id.Cmp)
	return devices, nil
}

// Whether a device that held the previous key no longer serves the mailbox.
func mailBlockDeparture(previous, current []Id) bool {
	for _, id := range previous {
		if !slices.Contains(current, id) {
			return true
		}
	}
	return false
}

// Another of her devices files the repo's shares this moment.
var errMailBlockSharesTaken = errors.New("mail: another of the person's devices shares the block set with its receivers")

// Takes the filing of the repo's shares for this device, in the receipt that all of her devices read and write by
// version. Each of them publishes a choice as it hears of it, and would file every share again. A claim lapses after
// half the time a choice waits for its receivers, and one from a clock further ahead than that is none.
func (self *mailBlockPublication) claimShares(ctx context.Context, vault *MailVault, device Id) error {
	now, claim := vault.clock.Now(), vault.settings.blockSettings().ReceiverTimeout/2
	if left := time.UnixMilli(self.SharesUntil).Sub(now); 0 < left && left <= claim && self.SharesBy != (Id{}) {
		if self.SharesBy == device {
			return nil
		}
		return errMailBlockSharesTaken
	}
	self.SharesBy, self.SharesUntil = device, now.Add(claim).UnixMilli()
	return self.save(ctx, vault)
}

// The shares that state's repo lacks for devices, and those of receivers that departed.
func mailBlockShareChanges(state *AclState, member, repo Id, devices []Id) (missing []Id, departed []Id) {
	shared := map[Id]bool{}
	for _, share := range state.repos[repo].shares {
		if !share.valid {
			continue
		}
		if !shared[share.subject] && !slices.Contains(devices, share.subject) && !state.ConsentedFor(share.subject, member) {
			departed = append(departed, share.subject)
		}
		shared[share.subject] = true
	}
	for _, device := range devices {
		if !state.ConsentedFor(device, member) && !shared[device] {
			missing = append(missing, device)
		}
	}
	return missing, departed
}

// Withdraws departed receivers and grants access only to current non-owner receivers, once claim lets this device file. A
// share waits until reads says that the repo stands at evs: one of a repo that nobody makes would stay in the network's log
// for good, and its receiver would ask evs for that repo's changes without end. A withdrawal waits for no read.
func mailBlockShares(ctx context.Context, binding *MailBinding, state *AclState, member, repo Id, devices []Id, reads func() error, claim func() error) error {
	row := state.repos[repo]
	if row == nil || row.kind != protocol.RepoKind_REPO_KIND_SECRET || row.deleted || row.ownerId != member || binding.FileStatement == nil {
		return fmt.Errorf("%w: the block set's repo does not stand yet", ErrMailUnbound)
	}
	missing, departed := mailBlockShareChanges(state, member, repo, devices)
	if len(missing) == 0 && len(departed) == 0 {
		return nil
	}
	var readErr error
	if 0 < len(missing) {
		readErr = reads()
	}
	if readErr != nil && len(departed) == 0 {
		return readErr
	}
	if err := claim(); err != nil {
		return err
	}
	for _, device := range departed {
		if err := binding.FileStatement(ctx, bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{RepoId: repo.Bytes(), Subject: device.Bytes()}); err != nil {
			return err
		}
	}
	if readErr != nil {
		return readErr
	}
	for _, device := range missing {
		if err := binding.FileStatement(ctx, bridge.SignedType_SIGNED_EVS_SHARE, &protocol.EvsShare{RepoId: repo.Bytes(), Subject: device.Bytes()}); err != nil {
			return err
		}
	}
	return nil
}

// An owner-only comparison of the real tags and receivers, independent of padding.
func mailBlockDigest(key []byte, senders []mailBlockSender, readers []mailBlockReader) []byte {
	slices.SortFunc(senders, func(a, b mailBlockSender) int {
		if a.key() < b.key() {
			return -1
		}
		if a.key() > b.key() {
			return 1
		}
		return 0
	})
	digest := hmac.New(sha256.New, key)
	for _, sender := range senders {
		tag := sender.tag(key)
		digest.Write(tag[:])
	}
	digest.Write([]byte{0})
	for _, reader := range readers {
		digest.Write(reader.device[:])
		digest.Write(reader.key.KeySha256)
	}
	return digest.Sum(nil)
}

// Brings the receivers' set to the mailbox's decisions. Done publishes, and so does each pass of each of her devices, so
// two may write at once: the one that lost takes the decisions and the set as the other left them and goes again.
func (self *MailClient) publishMailBlocks(ctx context.Context, book *mailBlockBook) error {
	return self.publishMailBlocksInTurn(ctx, book, func(book *mailBlockBook) error { return self.publishMailBlocksOnce(ctx, book) })
}

// Runs publish while no other publish of this device does. A Done and the pass its own writes wake would each find the
// set's repo not yet shared with a receiver, and each file the same share in the network's log.
func (self *MailClient) publishMailBlocksInTurn(ctx context.Context, book *mailBlockBook, publish func(book *mailBlockBook) error) error {
	select {
	case self.blockPublishTurn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-self.blockPublishTurn }()
	return publishMailBlockBook(ctx, book, publish)
}

// Publishes what the person has just chosen on this device. A device that joined a moment ago, in a network whose store is
// on a device, holds the designation of that store but not yet the key that opens it, which another of her devices hands
// it: her choice waits for it here, and does not come back to her as refused. So it does while another of her devices,
// which publishes the same decision in its own pass, makes the set's repo, and while this one waits to hear which storage
// format its network has, which it asks core again after each change to the network.
func (self *MailClient) publishMailChoice(ctx context.Context, book *mailBlockBook) error {
	err := awaitMailReceivers(ctx, self.clock, self.settings.Vault.blockSettings(), func() error { return self.publishMailBlocks(ctx, book) })
	if errors.Is(err, ErrDeviceSealNoReaderKey) {
		// the choice stands, and a receiver that is away hears of it from a later pass
		return nil
	}
	return err
}

// A choice is kept, and no receiver hears of it before the store takes a block set. On Community the person who holds the
// store turns the format on in its storage settings, and the next pass of any of her devices publishes the choice.
var ErrMailBlockFormat = errors.New("mail: blocking needs storage format 2, which this network's store does not take yet")

// Nil where the store takes a block set, a versionless file and so of storage format 2; ErrMailBlockFormat where it says
// it does not, and ErrMailUnbound while this device has not heard, with ErrEvsFormat2GateUnknown where it will.
func mailBlockStoreTakes(evs *EvsClient) error {
	if evs == nil {
		return ErrMailUnbound
	}
	// one reading of the gate: of two, the answer may come between, and neither would say that it did
	admitted, known := evs.Format2Gate()
	switch {
	case known && !admitted:
		return ErrMailBlockFormat
	case !evs.asksFormat2Gate():
		return fmt.Errorf("%w: evs does not admit format 2 yet", ErrMailUnbound)
	case !known:
		// what waits for the answer is awaitMailReceivers
		return fmt.Errorf("%w: %w", ErrMailUnbound, ErrEvsFormat2GateUnknown)
	}
	return nil
}

// The set's repo was refused as it was created. Its id stands in the receipt, which all of her devices read, so the first
// to create it is the one that does.
var errMailBlockRepoTaken = errors.New("mail: the block set's repo was refused, as it is where another device made it first")

// The answer to creating the set's repo: a refusal of the statement as errMailBlockRepoTaken with its cause.
func mailBlockRepoCreated(err error) error {
	if errors.Is(err, ErrSidecarActRefused) || errors.Is(err, ErrConfigRefused) {
		return fmt.Errorf("%w: %w", errMailBlockRepoTaken, err)
	}
	return err
}

// Whether another of her devices may be making the set's repo this moment: it took the id, it files the shares, or the
// repo stands in the network's state and its group, key or activation has not reached this device.
func mailBlockRepoForming(err error) bool {
	return errors.Is(err, errMailBlockRepoTaken) || errors.Is(err, errMailBlockSharesTaken) || connectionRepoUnsettled(err)
}

// Runs publish until it knows the receivers and the store's format and no other device is making the set's repo, every
// ReceiverCheckInterval and for ReceiverTimeout at most. What still stands in the way then is the answer.
func awaitMailReceivers(ctx context.Context, clock Clock, settings *MailBlockSettings, publish func() error) error {
	timeout := clock.After(settings.ReceiverTimeout)
	for {
		err := publish()
		if !errors.Is(err, errMailReceiversUnknown) && !errors.Is(err, ErrEvsFormat2GateUnknown) && !mailBlockRepoForming(err) {
			return err
		}
		select {
		case <-clock.After(settings.ReceiverCheckInterval):
		case <-timeout:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Runs publish, and again with the decisions read anew after each write that lost, up to the vault's WriteRetryCount.
func publishMailBlockBook(ctx context.Context, book *mailBlockBook, publish func(book *mailBlockBook) error) error {
	for attempt := 0; ; attempt++ {
		err := publish(book)
		if err == nil || !errors.Is(err, errDeviceSealConflict) && !errors.Is(err, ErrMailStoreConflict) || book.vault.settings.WriteRetryCount <= attempt {
			return err
		}
		if book, err = book.vault.blockBook(ctx); err != nil {
			return err
		}
	}
}

// Rotates on departure, conditionally writes the versionless file and updates local delivery. A receiver with no
// ReaderKey to seal to now holds up nobody else's set: the answer is then ErrDeviceSealNoReaderKey, once the rest have it.
func (self *MailClient) publishMailBlocksOnce(ctx context.Context, book *mailBlockBook) error {
	mailbox, err := self.mailboxId()
	if err != nil {
		return err
	}
	senders := book.blocks()
	publication, err := book.vault.blockPublication(ctx, len(senders) != 0)
	if err != nil || publication == nil {
		return err
	}
	key, err := book.vault.blockKey(ctx, nil)
	if err != nil {
		return err
	}
	defer clear(key)
	if self.sidecar == nil {
		// An embedded host with no sidecar has only its local receiver.
		publication.Version++
		set, err := newMailBlockSet(self.settings.Vault.blockSettings(), mailbox, key, publication.Version, senders)
		if err != nil {
			return err
		}
		if err := publication.save(ctx, book.vault); err != nil {
			return err
		}
		return self.blocks.install(set)
	}
	binding, _, state, err := self.state()
	if err != nil {
		return err
	}
	if err := mailBlockStoreTakes(binding.Evs); err != nil {
		return err
	}
	owner := book.vault.ownerMemberId
	devices, err := self.blockReceivers(binding, state, owner)
	if err != nil {
		return err
	}
	repo := publication.Repo
	if state.repos[repo] == nil {
		err := self.sidecar.createSecretRepoAt(ctx, binding.Evs, repo, EvsCreateRepoArgs{OwnerMemberId: &owner, Confirmed: true})
		if err := publication.renewRepo(ctx, book.vault, mailBlockRepoCreated(err)); err != nil {
			return err
		}
		state = binding.Engine.State()
		if state == nil {
			return fmt.Errorf("%w: no network state is verified yet", ErrMailUnbound)
		}
	}
	store := deviceSealSidecarStore{sidecar: self.sidecar}
	// the set that stands in the repo, nil for none yet; one that nobody makes gives way to another
	read := func() (*deviceSealFile, error) {
		file, err := store.readFile(ctx, repo, mailBlockFile, self.settings.Vault.blockSettings().FileMaxByteCount)
		return file, publication.renewRepo(ctx, book.vault, err)
	}
	reads := func() error { _, err := read(); return err }
	claim := func() error { return publication.claimShares(ctx, book.vault, self.sidecarId) }
	if err := mailBlockShares(ctx, binding, state, owner, repo, devices, reads, claim); err != nil {
		return err
	}
	keyDigest := sha256.Sum256(key)
	if mailBlockDeparture(publication.Receivers, devices) && hmac.Equal(keyDigest[:], publication.KeyDigest) {
		rotated, err := book.vault.blockKey(ctx, key)
		if err != nil {
			return err
		}
		clear(key)
		key = rotated
		defer clear(key)
		keyDigest = sha256.Sum256(key)
	}
	previous, err := read()
	if err != nil {
		return err
	}
	sealer, err := newSidecarDeviceSealer(self.sidecar)
	if err != nil {
		return err
	}
	readers, err := mailBlockReaders(ctx, sealer, repo, devices, self.clock.Now())
	if err != nil {
		return err
	}
	var away error
	if len(readers) < len(devices) {
		away = ErrDeviceSealNoReaderKey
		if len(readers) == 0 {
			// nobody could open a new set, and one that comes back may still open the set that stands
			return away
		}
	}
	digest := mailBlockDigest(key, senders, readers)
	// Whether the set that stands is the one this device would write. The set itself says so, by its mark: the receipt
	// is written after it, in another repo, so a device that went by the receipt alone took a set whose receipt was on
	// its way, or had lost to another write, for an old one, and wrote it again. Two devices then kept each other
	// writing, and Done ran out of tries between them.
	stands := func() bool { return previous != nil && mailBlockStands(previous.Content, publication.MarkKey, digest) }
	// The receipt of the set that stands at version.
	receipt := func(version uint64) error {
		if publication.Version == version && hmac.Equal(publication.Digest, digest) {
			return away
		}
		publication.KeyDigest, publication.Digest = keyDigest[:], digest
		publication.Receivers, publication.Version = devices, version
		if err := publication.save(ctx, book.vault); err != nil {
			return err
		}
		return away
	}
	if stands() {
		return receipt(previous.Version)
	}
	write := &deviceSealWrite{Path: mailBlockFile, Versionless: true}
	var head *evsSecretWriteHead
	if previous != nil {
		head = &previous.head
		write.IfVersion = previous.Version
	}
	// The decisions as they stand now that the set's version is read. A choice finished before this is in them, and one
	// finished after it is published by a write that follows this one or makes it lose, so no set drops a new block.
	if book, err = book.vault.blockBook(ctx); err != nil {
		return err
	}
	senders = book.blocks()
	digest = mailBlockDigest(key, senders, readers)
	if stands() {
		return receipt(previous.Version)
	}
	if len(publication.MarkKey) != mailBlockKeySize {
		publication.MarkKey = make([]byte, mailBlockKeySize)
		if _, err := rand.Read(publication.MarkKey); err != nil {
			return err
		}
		if err := publication.save(ctx, book.vault); err != nil {
			return err
		}
	}
	version := write.IfVersion + 1
	set, err := newMailBlockSet(self.settings.Vault.blockSettings(), mailbox, key, version, senders)
	if err != nil {
		return err
	}
	write.Content, err = mailBlockSeal(sealer, repo, set, readers, mailBlockMark(publication.MarkKey, digest))
	if err != nil {
		return err
	}
	if err := book.vault.consented(); err != nil {
		return err
	}
	if err := store.write(ctx, repo, []*deviceSealWrite{write}, head); err != nil {
		return err
	}
	if slices.Contains(devices, self.sidecarId) {
		if err := self.blocks.install(set); err != nil {
			return err
		}
	}
	if slices.ContainsFunc(devices, func(device Id) bool { return device != self.sidecarId }) {
		// each of the others refuses by the set it has until it loads this one
		self.sidecar.noteHeldWait(&HarnessWait{Row: "K-135", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsCall, On: "a receiver to load the newest blocks"})
	}
	return receipt(version)
}

// Trusted state supplies the repo and mailbox owners. The envelope cannot
// nominate a mailbox. An unreadable update leaves the last good set in use.
// Barrier mail.block.load.before, keyed by this device's sidecar, sits before
// the read, so a schedule can bring mail to a receiver that knows of a new
// set and has not read it.
func (self *MailClient) loadMailBlocks(ctx context.Context, state *AclState) {
	if self.sidecar == nil {
		return
	}
	testHookBarrier("mail.block.load.before", self.sidecarId.String())
	sealer, err := newSidecarDeviceSealer(self.sidecar)
	if err != nil {
		return
	}
	store := deviceSealSidecarStore{sidecar: self.sidecar}
	for _, source := range mailBlockSources(state, self.sidecarId, self.clock.Now()) {
		err := func() error {
			file, err := store.readFile(ctx, source.repo, mailBlockFile, self.settings.Vault.blockSettings().FileMaxByteCount)
			if err != nil || file == nil {
				return err
			}
			set, err := mailBlockOpen(self.settings.Vault.blockSettings(), sealer, self.sidecarId, source.repo, source.mailbox, file.Content)
			if err != nil {
				return err
			}
			return self.blocks.install(set)
		}()
		if ctx.Err() == nil && self.blocks.takeLoad(source.repo, err) {
			self.log.Warningf("[mail]block set %s: the newest one is not loaded: %v", source.repo, err)
		}
	}
}

// The block sets as a receiver's first session finds them, read within FirstLoadTimeout: a store that does not answer
// delays the receiver no longer, since its mail waits on the same store anyway.
func (self *MailClient) loadFirstMailBlocks(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, self.settings.Vault.blockSettings().FirstLoadTimeout)
	defer cancel()
	if seams := self.seams(); seams != nil && seams.loadBlocks != nil {
		seams.loadBlocks(ctx)
		return
	}
	if _, _, state, err := self.state(); err == nil {
		self.loadMailBlocks(ctx, state)
	}
}

// Watch evs head-change pushes without doing storage work in the callback: those of a mailbox this device reads, whose
// owner's devices publish. The sets shared with this device are leased (mail_block_watch.go). The answer ends both.
func (self *MailClient) watchMailBlocks(run *mailComponentRun) func() {
	stop := func() { self.stopMailBlockWatches(run) }
	if run.env == nil || run.env.Subprotocol == nil {
		return stop
	}
	remove, err := run.env.Subprotocol.Subscribe(PushTopicEvsPrefix, func(notice PushNotice) {
		if !notice.Resync && notice.Kind != uint32(protocol.MessageType_EVS_HEAD_CHANGED) {
			return
		}
		repo, err := ParseId(strings.TrimPrefix(notice.Topic, PushTopicEvsPrefix))
		if err != nil {
			return
		}
		_, _, state, err := self.state()
		if err != nil {
			return
		}
		row := state.repos[repo]
		if row != nil && row.kind == protocol.RepoKind_REPO_KIND_MAILBOX && state.ConsentedFor(self.sidecarId, row.ownerId) {
			self.changedMailBlocks()
		}
	})
	if err != nil {
		return stop
	}
	return func() {
		remove()
		stop()
	}
}
