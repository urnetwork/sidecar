//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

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
// and keys only after each cached generation matches what the authenticated source serves.
func (self *verifiedStorageMigrateGkmKeys) formMoved(ctx context.Context, migrationId Id, repoId Id, cause GkmCause) error {
	formed, err := self.destination.adoptedForm(repoId)
	if err != nil {
		return err
	}
	pins, move, release, err := self.openMovedSource(ctx, migrationId, repoId, cause, formed == nil)
	if err != nil {
		return err
	}
	defer release()
	manager := self.destination.manager(repoId)
	manager.flowLock.Lock()
	defer manager.flowLock.Unlock()
	existing, err := self.destination.adoptedForm(repoId)
	if err != nil {
		return err
	}
	if existing != nil {
		if existing.moved == nil || *existing.moved != *move || existing.generation != pins.generation ||
			existing.previousGroupId != pins.groupId {
			return fmt.Errorf("%w: the destination already holds another GroupForm", ErrGkmReformRefused)
		}
		// A crash after the adopted form's write can leave the old group pinned. Resume
		// the recorded reform before letting the migration proceed.
		current, err := self.destination.repoPins(repoId)
		if err != nil {
			return err
		}
		if current.groupId == existing.groupId {
			return nil
		}
		draft, err := manager.reformRecord()
		if err != nil {
			return err
		}
		if draft == nil || draft.groupId != existing.groupId {
			return ErrGkmReformRefused
		}
	}
	current, err := self.destination.repoPins(repoId)
	if err == nil {
		if current.groupId != pins.groupId || current.generation != pins.generation ||
			!bytes.Equal(current.commitment, pins.commitment) {
			return fmt.Errorf("%w: the destination has different group pins", ErrGkmReformRefused)
		}
	} else if !errors.Is(err, ErrGkmKeyMissing) {
		return err
	}
	state, err := storageMigrateGkmState(self.destination, self.args.DestinationGenesis)
	if err != nil {
		return err
	}
	if err := GkmFormSignerAllowed(state, repoId, self.destination.args.SidecarId); err != nil {
		return err
	}
	if err := self.seedMovedLadder(ctx, repoId, pins.generation, move.Digest); err != nil {
		return err
	}
	if current == nil {
		if err := self.destination.advancePins(repoId, func(next *gkmRepoPins) { *next = *pins }); err != nil {
			return err
		}
	}
	_, err = manager.reformInFlow(ctx, &GkmReformArgs{RepoId: repoId, Reseed: true, moved: move})
	return err
}

// Checks the exact source ladder again before releasing the source repo. Advancing the source while copy rounds
// run leaves the signed form pending rather than freeing generations it did not carry.
func (self *verifiedStorageMigrateGkmKeys) checkMovedCutover(ctx context.Context, migrationId Id, repoId Id, cause GkmCause) error {
	pins, move, release, err := self.openMovedSource(ctx, migrationId, repoId, cause, false)
	if err != nil {
		return err
	}
	defer release()
	form, err := self.destination.adoptedForm(repoId)
	if err != nil {
		return err
	}
	if form == nil || form.moved == nil || *form.moved != *move || form.previousGroupId != pins.groupId || form.generation != pins.generation {
		return fmt.Errorf("%w: the carried form differs from the source at cut-over", ErrGkmReformRefused)
	}
	return nil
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
// write fence after its use of these pins and cached statements. take first takes what the source serves past this client's
// records, for a repo whose form isn't signed yet.
func (self *verifiedStorageMigrateGkmKeys) openMovedSource(ctx context.Context, migrationId Id, repoId Id, cause GkmCause, take bool) (*gkmRepoPins, *GkmMovedLadder, func(), error) {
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
	if take {
		if err := self.takeMovedSource(ctx, repoId); err != nil {
			release()
			return nil, nil, nil, err
		}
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
	if err := recordLockContext(ctx, &manager.flowLock); err != nil {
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

// Requires the device's sealed generation pin to name the newest source group while writes remain frozen.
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
	if err != nil {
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
	if verdict.Refused || verdict.NotJudged {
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
