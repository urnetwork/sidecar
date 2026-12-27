//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The separately verified GKM clients and the source's per-repo write fence, acquired before reading its form and ladder.
// The store provider supplies trusted anchors and keeps the destination's keychain scoped to that store.
type StorageMigrateGkmCarryArgs struct {
	Source             *GkmGroupClient
	Destination        *GkmGroupClient
	SourceGenesis      [sha256.Size]byte
	DestinationGenesis [sha256.Size]byte
	FreezeSource       func(ctx context.Context, migrationId Id, repoId Id) (release func(), err error)
	// Brings the destination's client up to its log's tip, and to the keys this device's own clients of that store hold
	// of the repo, for a delivery that waits; nil leaves it waiting.
	CatchUp func(ctx context.Context, repoId Id) error
}

// A GKM carry over two independently authenticated stores. A source-less client can resume deliveries.
func NewStorageMigrateVerifiedGkmKeys(args *StorageMigrateGkmCarryArgs) (StorageMigrateKeysApi, error) {
	if args == nil || args.Destination == nil || args.SourceGenesis == ([sha256.Size]byte{}) ||
		args.DestinationGenesis == ([sha256.Size]byte{}) || args.SourceGenesis == args.DestinationGenesis {
		return nil, ErrStorageMigrationIncomplete
	}
	if args.Source != nil && (args.Source == args.Destination || args.FreezeSource == nil ||
		args.Source.args.NetworkId != args.Destination.args.NetworkId || args.Source.args.SidecarId != args.Destination.args.SidecarId) {
		return nil, ErrStorageMigrationIncomplete
	}
	if args.Destination.args.HeldKey != nil {
		return nil, fmt.Errorf("%w: a merge's destination opens by this device's own keys", ErrStorageMigrationIncomplete)
	}
	if args.Source != nil {
		from, fromNative := args.Source.args.Secrets.(*keychainSecrets)
		to, toNative := args.Destination.args.Secrets.(*keychainSecrets)
		if fromNative && toNative && from.instance == to.instance && from.networkId == to.networkId && from.prefix == to.prefix {
			return nil, fmt.Errorf("%w: the two stores share a GKM keychain namespace", ErrStorageMigrationIncomplete)
		}
	}
	carry := &verifiedStorageMigrateGkmKeys{
		storageMigrateGkmKeys: storageMigrateGkmKeys{source: args.Source, destination: args.Destination}, args: *args,
	}
	if _, err := storageMigrateGkmState(args.Destination, args.DestinationGenesis); err != nil {
		return nil, err
	}
	return carry, nil
}

// The verified carry delegates recipients to the destination's ordinary key delivery flows.
type verifiedStorageMigrateGkmKeys struct {
	storageMigrateGkmKeys
	args StorageMigrateGkmCarryArgs
}

// The ordinary delivery, tried once more where it waits, once the destination's client caught up. The first device to use
// a moved repo rotates it, and that is often this one, by its own clients of the store: gkm then takes deliveries of
// the new generation alone, whose rotator holds the key and wraps none to itself, so the carry's client could not make
// one on any later run either.
func (self *verifiedStorageMigrateGkmKeys) Deliver(ctx context.Context, repoId Id, holder GkmHolder) error {
	err := self.storageMigrateGkmKeys.Deliver(ctx, repoId, holder)
	if !errors.Is(err, ErrStorageMigrateKeysWaits) || self.args.CatchUp == nil {
		return err
	}
	if err := self.args.CatchUp(ctx, repoId); err != nil {
		return err
	}
	return self.storageMigrateGkmKeys.Deliver(ctx, repoId, holder)
}

// The recovery wrap, tried once more where it waits, as Deliver is.
func (self *verifiedStorageMigrateGkmKeys) recoveryWrap(ctx context.Context, migrationId Id, repoId Id, memberId []byte, completed string) (string, error) {
	receipt, err := self.storageMigrateGkmKeys.recoveryWrap(ctx, migrationId, repoId, memberId, completed)
	if !errors.Is(err, ErrStorageMigrateKeysWaits) || self.args.CatchUp == nil {
		return receipt, err
	}
	if err := self.args.CatchUp(ctx, repoId); err != nil {
		return "", err
	}
	return self.storageMigrateGkmKeys.recoveryWrap(ctx, migrationId, repoId, memberId, completed)
}

// The verified chain of the chosen store.
func storageMigrateGkmState(client *GkmGroupClient, genesis [sha256.Size]byte) (GkmAuthView, error) {
	state, err := client.currentState()
	if err != nil {
		return nil, err
	}
	if !state.OnChain(&bridge.AuthPin{Chain: genesis[:]}) {
		return nil, fmt.Errorf("%w: the chosen store's GKM Genesis is unverified", ErrStorageMigrationIncomplete)
	}
	return state, nil
}

// A verified carry needs the migration identity before it can sign a GroupForm.
func (self *verifiedStorageMigrateGkmKeys) Form(ctx context.Context, repoId Id) error {
	return fmt.Errorf("%w: the carry has no migration identity", ErrStorageMigrationIncomplete)
}

// Forms the group from one frozen, independently verified source. The source keychain supplies the signed bytes
// and keys only after each cached generation matches what the authenticated source serves. Safe to run again: a form
// that covers the source as it stands is the answer, and formed says whether this call made one. Where the source turned
// its key since this move's form, or the cause was raised, the destination's group is re-formed over the longer ladder
// (§10.5's merge row), since the destination takes no push of a generation its group lacks.
func (self *verifiedStorageMigrateGkmKeys) formMoved(ctx context.Context, migrationId Id, repoId Id, cause GkmCause) (formed bool, err error) {
	pins, move, release, err := self.openMovedSource(ctx, migrationId, repoId, cause)
	if err != nil {
		return false, err
	}
	defer release()
	manager := self.destination.manager(repoId)
	manager.flowLock.Lock()
	defer manager.flowLock.Unlock()
	drafted, err := self.finishMovedDraft(ctx, manager, move)
	if err != nil {
		return false, err
	}
	existing, err := self.destination.adoptedForm(repoId)
	if err != nil {
		return false, err
	}
	current, err := self.destination.repoPins(repoId)
	if errors.Is(err, ErrGkmKeyMissing) {
		current = nil
	} else if err != nil {
		return false, err
	}
	again := existing != nil
	if again {
		if existing.moved == nil || existing.moved.MigrationId != move.MigrationId || existing.moved.SourceGenesis != move.SourceGenesis ||
			pins.generation < existing.generation || current == nil || current.groupId != existing.groupId {
			return false, fmt.Errorf("%w: the destination already holds another GroupForm", ErrGkmReformRefused)
		}
		if err := self.checkMovedSourceGroup(ctx, repoId, existing, pins.groupId); err != nil {
			return false, err
		}
		if *existing.moved == *move && existing.generation == pins.generation {
			return drafted, nil
		}
	} else if current != nil && (current.groupId != pins.groupId || pins.generation < current.generation) {
		return false, fmt.Errorf("%w: the destination has different group pins", ErrGkmReformRefused)
	}
	if current != nil && current.generation == pins.generation && !bytes.Equal(current.commitment, pins.commitment) {
		return false, fmt.Errorf("%w: the destination has different group pins", ErrGkmReformRefused)
	}
	state, err := storageMigrateGkmState(self.destination, self.args.DestinationGenesis)
	if err != nil {
		return false, err
	}
	if err := GkmFormSignerAllowed(state, repoId, self.destination.args.SidecarId); err != nil {
		return false, err
	}
	// holds each generation the destination has already to the source's own
	if err := self.seedMovedLadder(ctx, repoId, pins.generation, move.Digest); err != nil {
		return false, err
	}
	if err := self.destination.advancePins(repoId, func(next *gkmRepoPins) {
		if current == nil {
			next.groupId = pins.groupId
		}
		next.generation, next.commitment = pins.generation, pins.commitment
	}); err != nil {
		return false, err
	}
	if again {
		// the standing form's record waits for its first rotation, which the new form's takes over
		if err := manager.putReformRecord(nil); err != nil {
			return false, err
		}
	}
	if _, err = manager.reformInFlow(ctx, &GkmReformArgs{RepoId: repoId, Reseed: true, moved: move, again: again}); err != nil {
		return false, err
	}
	return true, nil
}

// Ends a form of this move that a stop left between its draft and its adoption, over the ladder it was drafted with, so
// what the source added since is formed past it. drafted says whether one was.
func (self *verifiedStorageMigrateGkmKeys) finishMovedDraft(ctx context.Context, manager *gkmGroupManager, move *GkmMovedLadder) (drafted bool, err error) {
	record, err := manager.reformRecord()
	if err != nil || record == nil || record.phase == gkmReformPhaseFinishing {
		return false, err
	}
	request, form := &protocol.GkmGroupReformRequest{}, &protocol.GroupForm{}
	if err := proto.Unmarshal(record.request, request); err != nil {
		return false, fmt.Errorf("%w: a re-form record's request", ErrGkmMalformed)
	}
	if err := proto.Unmarshal(request.GetForm().GetBody(), form); err != nil {
		return false, fmt.Errorf("%w: a re-form record's GroupForm", ErrGkmMalformed)
	}
	moved, err := ParseGkmMovedLadder(form)
	if err != nil {
		return false, err
	}
	if moved == nil || moved.MigrationId != move.MigrationId || moved.SourceGenesis != move.SourceGenesis {
		return false, fmt.Errorf("%w: another GroupForm draft stands for the repo", ErrGkmReformRefused)
	}
	_, err = manager.reformInFlow(ctx, &GkmReformArgs{RepoId: manager.repoId, Reseed: true, moved: moved})
	return err == nil, err
}

// Holds form, one of this move's, to the group the source has now: the move's first form re-forms it, and each later one
// the group of the form before. A source that re-formed its own group since has devices no form here leads on.
func (self *verifiedStorageMigrateGkmKeys) checkMovedSourceGroup(ctx context.Context, repoId Id, form *gkmVerifiedForm, sourceGroupId Id) error {
	state, err := storageMigrateGkmState(self.destination, self.args.DestinationGenesis)
	if err != nil {
		return err
	}
	moved := form.moved
	walked := map[Id]bool{form.groupId: true}
	for form.previousGroupId != sourceGroupId {
		if walked[form.previousGroupId] {
			return fmt.Errorf("%w: the destination's GroupForms name each other in a circle", ErrGkmReformRefused)
		}
		walked[form.previousGroupId] = true
		signed, err := self.destination.serviceForm(ctx, repoId, form.previousGroupId)
		if err != nil {
			return err
		}
		if signed == nil {
			return fmt.Errorf("%w: the source re-formed its group since this move's form", ErrGkmReformRefused)
		}
		if form, err = gkmParseGroupForm(state, repoId, signed); err != nil {
			return err
		}
		if form.moved == nil || form.moved.MigrationId != moved.MigrationId || form.moved.SourceGenesis != moved.SourceGenesis {
			return fmt.Errorf("%w: the destination's GroupForms are not all this move's", ErrGkmReformRefused)
		}
	}
	return nil
}

// Checks the exact source ladder again before releasing the source repo, so no generation the form did not carry is
// freed with it.
func (self *verifiedStorageMigrateGkmKeys) checkMovedCutover(ctx context.Context, migrationId Id, repoId Id, cause GkmCause) error {
	pins, move, release, err := self.openMovedSource(ctx, migrationId, repoId, cause)
	if err != nil {
		return err
	}
	defer release()
	form, err := self.destination.adoptedForm(repoId)
	if err != nil {
		return err
	}
	if form == nil || form.moved == nil || *form.moved != *move || form.generation != pins.generation {
		return fmt.Errorf("%w: the carried form differs from the source at cut-over", ErrGkmReformRefused)
	}
	return self.checkMovedSourceGroup(ctx, repoId, form, pins.groupId)
}

// The signed form is the mark every destination writer sees.
func (self *verifiedStorageMigrateGkmKeys) MarkRotation(ctx context.Context, repoId Id, cause GkmCause) error {
	form, err := self.destination.adoptedForm(repoId)
	if err != nil {
		return err
	}
	if form == nil || form.moved == nil || form.moved.Cause != cause {
		return fmt.Errorf("%w: the carried rotation cause differs", ErrGkmReformRefused)
	}
	return nil
}

// The cause that this device signed into the form of this migration's copy.
func (self *verifiedStorageMigrateGkmKeys) movedFormCause(migrationId Id, repoId Id) (GkmCause, error) {
	if _, err := self.MigrationGroupFormDigest(migrationId, repoId); err != nil {
		return 0, err
	}
	form, err := self.destination.adoptedForm(repoId)
	if err != nil {
		return 0, err
	}
	return form.moved.Cause, nil
}

// Returns the exact signed form selected by the independently verified key carry.
func (self *verifiedStorageMigrateGkmKeys) MigrationGroupFormDigest(migrationId Id, repoId Id) ([sha256.Size]byte, error) {
	form, err := self.destination.adoptedForm(repoId)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	if form == nil || form.moved == nil || form.moved.MigrationId != migrationId || form.moved.SourceGenesis != self.args.SourceGenesis {
		return [sha256.Size]byte{}, fmt.Errorf("%w: the destination holds no form of this migration", ErrGkmReformRefused)
	}
	return sha256.Sum256(form.signedBytes), nil
}

// Opens both store policies and proves the source's newest group and exact ladder. The caller releases the source
// write fence after its use of these pins and cached statements. What the source serves past this client's
// records is taken first (takeSourceGenerations).
func (self *verifiedStorageMigrateGkmKeys) openMovedSource(ctx context.Context, migrationId Id, repoId Id, cause GkmCause) (*gkmRepoPins, *GkmMovedLadder, func(), error) {
	if self.source == nil || migrationId == (Id{}) || self.args.FreezeSource == nil {
		return nil, nil, nil, ErrStorageMigrationIncomplete
	}
	if _, err := storageMigrateGkmState(self.destination, self.args.DestinationGenesis); err != nil {
		return nil, nil, nil, err
	}
	release, err := self.args.FreezeSource(ctx, migrationId, repoId)
	if err != nil {
		return nil, nil, nil, err
	}
	if release == nil {
		return nil, nil, nil, ErrStorageMigrationIncomplete
	}
	if err := self.takeSourceGenerations(ctx, repoId); err != nil {
		release()
		return nil, nil, nil, err
	}
	pins, digest, err := self.readMovedSourceLadder(ctx, repoId)
	if err != nil {
		release()
		return nil, nil, nil, err
	}
	move := &GkmMovedLadder{MigrationId: migrationId, SourceGenesis: self.args.SourceGenesis, Digest: digest, Cause: cause}
	return pins, move, release, nil
}

// Takes the source's generations of repoId into the source client's own records, each verified as at any device. A move's
// clients keep their records apart from the device's own, so they start with none, and a merge copies sealed content, which
// asks for no key. It writes nothing to the source, which takes no write meanwhile, and follows no group formed again.
func (self *verifiedStorageMigrateGkmKeys) takeMovedSource(ctx context.Context, repoId Id) error {
	state, err := storageMigrateGkmState(self.source, self.args.SourceGenesis)
	if err != nil {
		return err
	}
	manager := self.source.manager(repoId)
	if err := manager.flowLock.LockWithin(ctx); err != nil {
		return err
	}
	defer manager.flowLock.Unlock()
	if err := manager.takeGenerationsInFlow(ctx, state); err != nil {
		return err
	}
	pins, err := self.source.repoPins(repoId)
	if err != nil {
		return err
	}
	return manager.walkLadderInFlow(ctx, state, pins.groupId, 1)
}

// Takes the generations another device of the source turned the key to since this client last read it.
func (self *verifiedStorageMigrateGkmKeys) takeSourceGenerations(ctx context.Context, repoId Id) error {
	if pins, err := self.source.repoPins(repoId); errors.Is(err, ErrGkmKeyMissing) || err == nil && (pins.groupId == (Id{}) || pins.generation == 0) {
		// a client that keeps no record of the repo yet
		if err := self.takeMovedSource(ctx, repoId); err != nil {
			return err
		}
	}
	taken := uint64(0)
	for {
		pins, err := self.source.repoPins(repoId)
		if err != nil {
			return err
		}
		if pins.groupId == (Id{}) || pins.generation == 0 {
			return ErrGkmKeyMissing
		}
		reply, err := self.source.movedLadderPage(ctx, repoId, pins.groupId, pins.generation)
		if err != nil {
			return err
		}
		if len(reply.GetGenerations()) == 0 {
			return nil
		}
		if pins.generation <= taken {
			return fmt.Errorf("%w: the source serves generations past gen/%d that this device cannot take", ErrGkmWait, taken)
		}
		taken = pins.generation
		if _, err := self.source.RepoKey(ctx, repoId, pins.generation+uint64(len(reply.GetGenerations()))); err != nil {
			return err
		}
	}
}

// Checks the source's served ladder against the source device's trusted generation records and exact tip.
func (self *verifiedStorageMigrateGkmKeys) readMovedSourceLadder(ctx context.Context, repoId Id) (*gkmRepoPins, [sha256.Size]byte, error) {
	pins, err := self.source.repoPins(repoId)
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	if pins.groupId == (Id{}) || pins.generation == 0 {
		return nil, [sha256.Size]byte{}, ErrGkmKeyMissing
	}
	if err := self.checkMovedSourceForm(ctx, repoId, pins); err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	fold := NewGkmMovedLadderFold(repoId)
	for version := uint64(0); version < pins.generation; {
		reply, err := self.source.movedLadderPage(ctx, repoId, pins.groupId, version)
		if err != nil {
			return nil, [sha256.Size]byte{}, err
		}
		if len(reply.GetGenerations()) == 0 || uint64(len(reply.GetGenerations())) > pins.generation-version {
			return nil, [sha256.Size]byte{}, fmt.Errorf("%w: the source ladder differs from the held tip", ErrGkmWait)
		}
		for _, signed := range reply.GetGenerations() {
			version++
			held, err := self.source.heldGeneration(repoId, version)
			if err != nil {
				return nil, [sha256.Size]byte{}, err
			}
			if held.poisoned || !proto.Equal(held.generation.Signed, signed) || version == pins.generation && held.key == nil {
				return nil, [sha256.Size]byte{}, fmt.Errorf("%w: the source's gen/%d is not verified and held", ErrGkmWait, version)
			}
			raw, err := gkmSignedBytes(signed)
			if err != nil {
				return nil, [sha256.Size]byte{}, err
			}
			if err := fold.Add(raw); err != nil {
				return nil, [sha256.Size]byte{}, err
			}
		}
	}
	after, err := self.source.movedLadderPage(ctx, repoId, pins.groupId, pins.generation)
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	if len(after.GetGenerations()) != 0 || !bytes.Equal(pins.commitment, fold.commitment) {
		return nil, [sha256.Size]byte{}, fmt.Errorf("%w: the source has a different GKM head", ErrGkmReformRefused)
	}
	// Only the generation pin crosses stores, never the source's MLS epoch or leaf state.
	return &gkmRepoPins{groupId: pins.groupId, generation: pins.generation, commitment: pins.commitment}, fold.Digest(), nil
}

// Requires the device's sealed generation pin to name the newest source group while writes remain frozen. A form whose
// signer was pinned before what the source's log retains here, as every older one is once this device started again, is
// not judged and counts against no one (§10.9's judged row): its signature verified, and the group it names has to be the
// one this device took and sealed when it was judged.
func (self *verifiedStorageMigrateGkmKeys) checkMovedSourceForm(ctx context.Context, repoId Id, pins *gkmRepoPins) error {
	state, err := storageMigrateGkmState(self.source, self.args.SourceGenesis)
	if err != nil {
		return err
	}
	api, ok := self.source.args.Api.(gkmMigrationFormReader)
	if !ok {
		return fmt.Errorf("%w: the source cannot prove its latest GroupForm", ErrStorageMigrationIncomplete)
	}
	signed, err := api.LatestMigrationForm(ctx, repoId)
	if err != nil {
		return err
	}
	form, err := gkmParseGroupForm(state, repoId, signed)
	// an earlier merge's form whose signer has gone since is one this device took while it was judged too
	if err != nil && !errors.Is(err, ErrGkmMovedFormUnvouched) {
		return err
	}
	if form.auth == nil && form.previousGroupId == (Id{}) {
		form, err = self.source.verifyRecoveryGroupForm(ctx, state, repoId, signed)
		if err != nil {
			return err
		}
	}
	verdict, err := gkmJudgeFormSigner(state, repoId, form)
	if err != nil {
		return err
	}
	if verdict.Refused {
		return fmt.Errorf("%w: the source GroupForm's signer did not verify at its pin: %s", ErrGkmReformRefused, verdict.Detail)
	}
	if form.groupId != pins.groupId || pins.generation < form.generation {
		return fmt.Errorf("%w: the source's newest GroupForm names a group or generation the device has not taken", ErrGkmReformRefused)
	}
	return nil
}

// The source can change between the two reads, or a local record can fail authentication.
// Stage each complete record privately and verify the entire fold again before publishing even
// generation one. Native keychains promote the staged records with one ordinary keychain.ur swap.
func (self *verifiedStorageMigrateGkmKeys) seedMovedLadder(ctx context.Context, repoId Id, top uint64, digest [sha256.Size]byte) error {
	if top == 0 {
		return ErrGkmKeyMissing
	}
	defer lockGkmRepoRecords(repoId)()
	destination := self.destination
	// the ladder is the source's until its form is taken, and the destination's from then on
	source, target := self.args.SourceGenesis[:], self.args.DestinationGenesis[:]
	if err := destination.records.checkForgottenIn(repoId, source, target); err != nil {
		return err
	}
	if err := self.source.records.checkForgottenIn(repoId, source); err != nil {
		return err
	}
	if last, err := destination.newestHeldGeneration(repoId); err == nil {
		if last.generation.Rotate.GetGeneration() > top {
			return fmt.Errorf("%w: a newer generation is already held", ErrGkmReformRefused)
		}
	} else if !errors.Is(err, ErrGkmKeyMissing) {
		return err
	}

	scoped, native := destination.args.Secrets.(*keychainSecrets)
	var writer *BlobWriter
	var opened *keychain
	var edit keychainEdit
	var stage string
	var saved uint64
	if native {
		var err error
		opened, err = scoped.instance.keychainFor(scoped.networkId)
		if err != nil {
			return err
		}
		writer = NewBlobWriter(destination.records.files, NewBlobBudget(0))
		writer.SetLimit(keychainMaxByteCount)
		defer writer.Abort()
		edit.staged = map[string]keychainRecordPosition{}
	} else {
		// Custom Secrets implementations have no keychain transaction. Keep their private
		// staging names separate from every gen/ key, even across a restart.
		stage = gkmRepoRecordName(repoId, "moved-stage/"+gkmPathId(NewId())+"/")
		defer func() {
			for ; saved > 0; saved-- {
				name := stage + gkmPathGeneration(saved)
				if destination.records.files != nil {
					_ = destination.records.files.Remove(name)
				} else {
					_ = destination.args.Secrets.Delete(name)
				}
			}
		}()
	}
	var offset int64
	fold := NewGkmMovedLadderFold(repoId)
	for version := uint64(0); version < top; version++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		generation := version + 1
		held, err := self.source.heldGeneration(repoId, generation)
		if err != nil {
			return err
		}
		if held.poisoned || generation == top && held.key == nil {
			return fmt.Errorf("%w: the source's gen/%d is no longer usable", ErrGkmWait, generation)
		}
		raw, err := gkmSignedBytes(held.generation.Signed)
		if err != nil {
			return err
		}
		if err := fold.Add(raw); err != nil {
			return err
		}
		if existing, err := destination.heldGeneration(repoId, generation); err == nil {
			if existing.poisoned || !proto.Equal(existing.generation.Signed, held.generation.Signed) {
				return fmt.Errorf("%w: the destination generation is poisoned or differs from the source", ErrGkmReformRefused)
			}
			if existing.key != nil {
				held.key = existing.key
			}
		} else if !errors.Is(err, ErrGkmKeyMissing) {
			return err
		}
		value, err := held.encode()
		if err != nil {
			return err
		}
		if native {
			name, nameErr := scoped.recordName(gkmGenerationRecordName(repoId, generation))
			if nameErr != nil {
				clear(value)
				return nameErr
			}
			edit.staged[name] = keychainRecordPosition{offset: offset, size: int64(len(value)), digest: sha256.Sum256(value)}
			_, err = writer.Write(value)
			offset += int64(len(value))
		} else {
			saved = generation
			err = destination.records.write(stage+gkmPathGeneration(generation), value)
		}
		clear(value)
		if err != nil {
			return err
		}
	}
	if fold.Digest() != digest {
		return fmt.Errorf("%w: the frozen source ladder changed before the form was signed", ErrGkmReformRefused)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if native {
		blob, err := writer.Blob()
		if err != nil {
			return err
		}
		defer blob.Close()
		reader := blob.Reader()
		defer reader.Close()
		edit.source = reader
		if err := opened.updateRecords(edit); err != nil {
			return err
		}
	} else {
		for version := uint64(0); version < top; version++ {
			generation := version + 1
			value, err := destination.records.read(stage+gkmPathGeneration(generation), keychainMaxByteCount)
			if err != nil {
				return err
			}
			err = destination.args.Secrets.Put(gkmGenerationRecordName(repoId, generation), value)
			clear(value)
			if err != nil {
				return err
			}
		}
	}
	destination.generationWaits.held(repoId)
	return nil
}
