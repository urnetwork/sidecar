// A device's second look before it calls a store rolled back (§10.5's state, §10.14's pinned reads; owner decision 816).
// An answer without the generation or the epoch this device pins is a fork, which stops its sealing for good, unless
// the store only holds the repo in part: a move's source frees the group's objects while it still resolves the group,
// and its destination resolves the group before they land. So the device asks again with pinned=1, which gkm answers
// over a repo it holds whole alone. A refusal is the store's outage, never a fork: a store that lies so withholds no
// more than one that answers nothing, and the pin stays where it is. Another commitment or authenticator at the pin
// itself is evidence whatever state the repo is in, so it is judged with no second look.

package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"strconv"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The query a pinned read adds to its route's own.
const gkmPinnedReadQuery = "&pinned=1"

// A store that tells an absence at a pin from a repo it holds in part. An adapter without it is judged by its plain
// answer.
type gkmPinnedReader interface {
	PinnedGenerations(ctx context.Context, repoId Id, groupId Id, since uint64) (*protocol.GkmGenerationsReply, error)
	PinnedEpochs(ctx context.Context, repoId Id, groupId Id, after uint64) (*protocol.GkmEpochsReply, error)
	PinnedDropKeys(ctx context.Context, repoId Id, since uint64) (*protocol.GkmGenerationsReply, error)
}

// GET /gkm/groups/<id>/gen?since=&limit=1&pinned=1: the GenRotate after since, answered over a repo held whole alone.
func (self *GkmApi) PinnedGenerations(ctx context.Context, repoId Id, groupId Id, since uint64) (*protocol.GkmGenerationsReply, error) {
	return self.generations(ctx, repoId, groupId, since, 1, self.settings.MovedLadderReplyMaxByteCount, true)
}

// GET /gkm/groups/<id>/epochs?after=&pinned=1: Epochs, answered over a repo held whole alone.
func (self *GkmApi) PinnedEpochs(ctx context.Context, repoId Id, groupId Id, after uint64) (*protocol.GkmEpochsReply, error) {
	scopes, err := self.scopesFor(&repoId, GkmScopeRoleRead)
	if err != nil {
		return nil, err
	}
	path := gkmGroupPath(groupId, "/epochs?after="+strconv.FormatUint(after, 10)+gkmPinnedReadQuery)
	return self.epochs(ctx, scopes, path, false)
}

// GET /gkm/repos/<id>/drop-key?since=&first=1&pinned=1: DropKeysFrom, answered over a repo held whole alone. The pin is
// the first after since, and an answer of the newest alone would lack it once more than a page stands past it.
func (self *GkmApi) PinnedDropKeys(ctx context.Context, repoId Id, since uint64) (*protocol.GkmGenerationsReply, error) {
	scopes, err := self.scopesFor(&repoId, GkmScopeRoleDeposit)
	if err != nil {
		return nil, err
	}
	path := "/gkm/repos/" + gkmUrlId(repoId) + "/drop-key?since=" + strconv.FormatUint(since, 10) + gkmDropKeyFirstQuery + gkmPinnedReadQuery
	return self.dropKeys(ctx, scopes, path, false)
}

// Whether the store serves a GenRotate at the generation this device pins, once a plain read answered without it.
// false says the store holds the repo whole and not the pin, a fork; an error says it cannot be judged now.
func (self *GkmGroupClient) pinnedGenerationStands(ctx context.Context, repoId Id, pins *gkmRepoPins, generation uint64) (bool, error) {
	reader, ok := self.args.Api.(gkmPinnedReader)
	if !ok {
		return false, nil
	}
	reply, err := reader.PinnedGenerations(ctx, repoId, pins.groupId, generation-1)
	if err != nil {
		return false, gkmPinnedReadFailure(err)
	}
	return self.firstRotateIsHeld(repoId, reply.GetGenerations(), pins, generation)
}

// pinnedGenerationStands over the drop-key route, a depositor's one read, whose group is the repo's newest form's.
func (self *GkmGroupClient) pinnedDropKeyStands(ctx context.Context, repoId Id, pins *gkmRepoPins) (bool, error) {
	reader, ok := self.args.Api.(gkmPinnedReader)
	if !ok {
		return false, nil
	}
	reply, err := reader.PinnedDropKeys(ctx, repoId, pins.generation-1)
	if err != nil {
		return false, gkmPinnedReadFailure(err)
	}
	return self.firstRotateIsHeld(repoId, reply.GetGenerations(), pins, pins.generation)
}

// pinnedGenerationStands for the epoch this device adopted: the store serves it or one past it.
func (self *GkmGroupClient) pinnedEpochStands(ctx context.Context, repoId Id, pins *gkmRepoPins) (bool, error) {
	reader, ok := self.args.Api.(gkmPinnedReader)
	if !ok {
		return false, nil
	}
	reply, err := reader.PinnedEpochs(ctx, repoId, pins.groupId, pins.epoch-1)
	if err != nil {
		return false, gkmPinnedReadFailure(err)
	}
	return 0 < len(reply.GetEpochs()), nil
}

// Why a pin could not be judged: the store's own answer, which every caller reads as the plain read's.
func gkmPinnedReadFailure(err error) error {
	return fmt.Errorf("gkm answered without this device's pin and does not say it holds the repo whole: %w", err)
}

// Whether the first of generations is the repo's GenRotate of generation: of the group this device's pins name, or of the
// one that the statement it holds there names, since a merge or a re-form moves the pins and leaves the statement as it
// was signed. Its commitment is the plain read's to judge, which goes again.
func (self *GkmGroupClient) firstRotateIsHeld(repoId Id, generations []*bridge.Signed, pins *gkmRepoPins, generation uint64) (bool, error) {
	if len(generations) == 0 {
		return false, nil
	}
	rotate := &protocol.GenRotate{}
	if err := proto.Unmarshal(generations[0].GetBody(), rotate); err != nil {
		return false, fmt.Errorf("%w: gen/%d", ErrGkmReplyInvalid, generation)
	}
	if rotate.GetGeneration() != generation {
		return false, nil
	}
	if bytes.Equal(rotate.GetGroupId(), pins.groupId.Bytes()) {
		return true, nil
	}
	held, err := self.heldGeneration(repoId, generation)
	if err != nil {
		return false, err
	}
	return bytes.Equal(rotate.GetGroupId(), held.generation.Rotate.GetGroupId()), nil
}
