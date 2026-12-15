//go:build linux && !android && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var errCommunityStoreLogCustody = errors.New("evs: staged Store authorization log not verified")

// Only the prospective holder itself, with the current fully verified config follower and enrollment pin, can
// check an inactive handoff's log against its independently known tip. The candidate bytes never supply this
// trust. The socket witness is a separate client-side prerequisite and is not evidence of this disk's contents.
type communityStoreLogTrust struct {
	target     EvsStoreTarget
	clientId   Id
	generation int64
	nowMs      int64
}

// Captures the verified Store target and enrollment only when this device is the designated holder.
func (self *Sidecar) communityStoreLogTrust() (communityStoreLogTrust, error) {
	target, err := self.CommunityEvsStoreTarget()
	if err != nil {
		return communityStoreLogTrust{}, fmt.Errorf("%w: %w", errCommunityStoreLogCustody, err)
	}
	identity := self.currentIdentity()
	if identity == nil || target.NetworkId != identity.NetworkId || target.SidecarId != identity.SidecarId ||
		!bytes.Equal(target.IdentityPublicKey[:], identity.IdentityPublicKey) {
		return communityStoreLogTrust{}, fmt.Errorf("%w: the local device is not the signed Store holder", errCommunityStoreLogCustody)
	}
	return communityStoreLogTrust{target: target, clientId: identity.ClientId, generation: identity.Generation,
		nowMs: self.clock.Now().UnixMilli()}, nil
}

// Rejects a change to the holder, its enrollment or the verified log tip during staging.
func (self *Sidecar) checkCommunityStoreLogTrust(want communityStoreLogTrust) error {
	got, err := self.communityStoreLogTrust()
	if err != nil {
		return err
	}
	gotPin, wantPin := got.target.VerifiedAt, want.target.VerifiedAt
	got.target.VerifiedAt, want.target.VerifiedAt = nil, nil
	if got.clientId != want.clientId || got.generation != want.generation || got.target != want.target || !proto.Equal(gotPin, wantPin) {
		return fmt.Errorf("%w: the signed Store holder or its verified tip changed", errCommunityStoreLogCustody)
	}
	return nil
}

// Stages the complete authorization-log prefix for D-EVS-77's whole move. staging is an already durable, privately
// owned migration directory, not the live engine's Store. The caller owns it and the input bytes during the call.
// The source may offer only bytes, never a trusted tip, Genesis or actor. A pruned ConfigRetained is insufficient.
// Creates are exact and resumable, then the files themselves are replayed again. Nothing here fences the source,
// activates a destination, returns a serving ConfigLog, mounts a handler or grants routing authority.
func (self *Sidecar) stageCommunityStoreLog(ctx context.Context, staging *os.Root, offer *ConfigRetained) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	trust, err := self.communityStoreLogTrust()
	if err != nil {
		return err
	}
	target := trust.target
	if staging == nil || offer == nil || uint64(len(offer.Entries)) != target.VerifiedAt.GetVersion() {
		return fmt.Errorf("%w: a complete prefix through the verified tip is required", errCommunityStoreLogCustody)
	}
	rowsUsed := make(map[[sha256.Size]byte][]byte)
	rows := ConfigRowsOnlySource(func(networkId Id, digest []byte) ([]byte, error) {
		if len(digest) != sha256.Size || networkId != target.NetworkId {
			return nil, ErrConfigRowsUnavailable
		}
		key := [sha256.Size]byte(digest)
		body, ok := offer.Rows[key]
		if !ok || len(body) > configRowsMaxByteCount {
			return nil, ErrConfigRowsUnavailable
		}
		rowsUsed[key] = body
		return body, nil
	})
	entry := func(n uint64) ([]byte, error) {
		if n == 0 {
			return offer.SignedGenesis, nil
		}
		return offer.Entries[n-1], nil
	}
	if err := replayCommunityStoreLog(ctx, trust, entry, rows); err != nil {
		return err
	}
	if err := self.checkCommunityStoreLogTrust(trust); err != nil {
		return err
	}
	put := func(key string, body []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := createCommunityStoreLogObject(staging, key, body); err != nil {
			return fmt.Errorf("%w: staged object write: %w", errCommunityStoreLogCustody, storeFault(err))
		}
		return nil
	}
	// A base's content-addressed rows precede its immutable log object.
	for hash, body := range rowsUsed {
		if err := put(ConfigRowsKey(target.NetworkId, hash[:]), body); err != nil {
			return err
		}
	}
	if err := put(ConfigEntryKey(target.NetworkId, 0), offer.SignedGenesis); err != nil {
		return err
	}
	for i, body := range offer.Entries {
		if err := put(ConfigEntryKey(target.NetworkId, uint64(i)+1), body); err != nil {
			return err
		}
	}
	return self.verifyCommunityStoreLogAt(ctx, staging, trust)
}

// Reopens the staging tree without any source bytes and rechecks the exact tip. The holder still has to know
// the tip and Genesis independently. This is not a cold bootstrap from disk or proof that a remote peer holds it.
func (self *Sidecar) verifyCommunityStoreLog(ctx context.Context, staging *os.Root) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	trust, err := self.communityStoreLogTrust()
	if err != nil {
		return err
	}
	return self.verifyCommunityStoreLogAt(ctx, staging, trust)
}

// Rejects extra log positions, replays the staged files through the pinned tip and rechecks the holder.
func (self *Sidecar) verifyCommunityStoreLogAt(ctx context.Context, staging *os.Root, trust communityStoreLogTrust) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if staging == nil {
		return errCommunityStoreLogCustody
	}
	target := trust.target
	// A matching prefix does not permit a second, unverified continuation in the inactive tree.
	prefix := ConfigEntryKeyPrefix(target.NetworkId)
	dir, err := staging.Open(strings.TrimSuffix(prefix, "/"))
	if err != nil {
		return fmt.Errorf("%w: list staged positions: %w", errCommunityStoreLogCustody, storeFault(err))
	}
	defer dir.Close()
	for {
		items, err := dir.ReadDir(128)
		for _, item := range items {
			key := prefix + item.Name() + "/_"
			n, ok := ParseConfigEntryKey(target.NetworkId, key)
			if !ok || !item.IsDir() || key != ConfigEntryKey(target.NetworkId, n) || n > target.VerifiedAt.GetVersion() {
				return fmt.Errorf("%w: an unexpected staged log position", errCommunityStoreLogCustody)
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: list staged positions: %w", errCommunityStoreLogCustody, storeFault(err))
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	read := func(n uint64) ([]byte, error) {
		body, err := readCommunityStoreLogObject(staging, ConfigEntryKey(target.NetworkId, n), configClientDocumentMaxByteCount, false)
		if err != nil {
			return nil, storeFault(err)
		}
		return body, nil
	}
	rows := ConfigRowsOnlySource(func(networkId Id, digest []byte) ([]byte, error) {
		if len(digest) != sha256.Size || networkId != target.NetworkId {
			return nil, ErrConfigRowsUnavailable
		}
		body, err := readCommunityStoreLogObject(staging, ConfigRowsKey(networkId, digest), configRowsMaxByteCount, false)
		if err != nil {
			return nil, storeFault(err)
		}
		return body, nil
	})
	if err := replayCommunityStoreLog(ctx, trust, read, rows); err != nil {
		return err
	}
	return self.checkCommunityStoreLogTrust(trust)
}

// Strict replay from S(0), not ConfigLog's checkpoint restore. Keyless Apply verifies the ordinary signed statements
// and base signatures/rows. We only trust the base projections because the complete prefix must end at the holder's
// independently full-checked exact tip. Do not use this result as full-reader provenance on another device.
func replayCommunityStoreLog(ctx context.Context, trust communityStoreLogTrust, entry func(uint64) ([]byte, error), rows ConfigRowsOnlySource) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	target := trust.target
	genesis, err := entry(0)
	if err != nil {
		return fmt.Errorf("%w: read signed Genesis: %w", errCommunityStoreLogCustody, err)
	}
	if len(genesis) > configClientDocumentMaxByteCount || bridge.GenesisChain(genesis) != target.GenesisSha256 {
		return fmt.Errorf("%w: another Genesis", errCommunityStoreLogCustody)
	}
	log, err := NewConfigLogRowsOnly(nil, genesis)
	if err != nil {
		return fmt.Errorf("%w: %w", errCommunityStoreLogCustody, err)
	}
	if log.networkId != target.NetworkId {
		return fmt.Errorf("%w: another network", errCommunityStoreLogCustody)
	}
	designated := false
	for i := uint64(0); i < target.VerifiedAt.GetVersion(); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := i + 1
		body, err := entry(n)
		if err != nil {
			return fmt.Errorf("%w: read position %d: %w", errCommunityStoreLogCustody, n, err)
		}
		if len(body) > configClientDocumentMaxByteCount {
			return fmt.Errorf("%w: position %d is too large", errCommunityStoreLogCustody, n)
		}
		var parsed bridge.AuthEntry
		if err := proto.Unmarshal(body, &parsed); err != nil {
			return fmt.Errorf("%w: position %d: %w", errCommunityStoreLogCustody, n, err)
		}
		// The chain commits the fields, not the outer encoding. Native sequencers write deterministic
		// envelopes. Require exactly that shape, with no unknown fields, and preserve Signed bodies verbatim.
		canonical, err := (proto.MarshalOptions{Deterministic: true}).Marshal(&parsed)
		if err != nil || len(parsed.ProtoReflect().GetUnknown()) != 0 || !bytes.Equal(canonical, body) {
			return fmt.Errorf("%w: noncanonical entry envelope at %d", errCommunityStoreLogCustody, n)
		}
		verdict, err := log.Apply(body, rows)
		if err != nil {
			return fmt.Errorf("%w: position %d: %w", errCommunityStoreLogCustody, n, err)
		}
		// A refused statement is still a position in a witnessed log. It has no effect but stays on the
		// exact chain. The particular Store designation below must actually have taken effect.
		if verdict.Pin.GetVersion() != n {
			return fmt.Errorf("%w: unexpected sequence at %d", errCommunityStoreLogCustody, n)
		}
		if n == target.DesignatedAt && verdict.Accepted() {
			kept := log.keptEntry(n)
			if kept != nil && kept.statement != nil {
				set, ok := kept.statement.body.(*protocol.IndexerSet)
				designated = ok && set.GetStore() && bytes.Equal(set.GetSidecarId(), target.SidecarId.Bytes())
			}
		}
	}
	state := log.State()
	indexer, found := state.communityStoreIndexerAt(max(trust.nowMs, state.timeMs))
	if !proto.Equal(log.Pin(), target.VerifiedAt) || !designated || !found || indexer.SidecarId != target.SidecarId ||
		indexer.At != target.DesignatedAt || !bytes.Equal(state.IdentityKey(indexer.SidecarId), target.IdentityPublicKey[:]) {
		return fmt.Errorf("%w: the disk log does not reproduce the exact signed holder and tip", errCommunityStoreLogCustody)
	}
	return nil
}

// Immutable creation for this inactive handoff. This is not the mutable ServiceHost.Blobs backend. A failed sync
// never acknowledges the candidate, even if a link remains visible. A retry must compare and sync that exact file.
func createCommunityStoreLogObject(staging *os.Root, key string, body []byte) error {
	dir := path.Dir(key)
	if err := staging.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	temp := ".store-log-" + rand.Text()
	file, err := staging.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if temp != "" {
			_ = staging.Remove(temp)
		}
	}()
	_, writeErr := file.Write(body)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	if err := staging.Link(temp, key); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			return err
		}
		existing, err := readCommunityStoreLogObject(staging, key, len(body), true)
		if err != nil {
			return err
		}
		if !bytes.Equal(existing, body) {
			return errors.New("an immutable staged object differs")
		}
	}
	// Persist the link and every containing directory, including removal of the temporary name.
	if err := staging.Remove(temp); err != nil {
		return err
	}
	temp = ""
	for {
		file, err := staging.Open(dir)
		if err != nil {
			return err
		}
		syncErr := file.Sync()
		closeErr := file.Close()
		if syncErr != nil {
			return syncErr
		}
		if closeErr != nil {
			return closeErr
		}
		if dir == "." {
			return nil
		}
		dir = path.Dir(dir)
	}
}

// Reads a bounded regular file and optionally syncs the same open file before returning.
func readCommunityStoreLogObject(staging *os.Root, key string, limit int, sync bool) ([]byte, error) {
	// Inspect the opened object. Do not follow a symlink at a key or block opening a non-regular object.
	file, err := staging.OpenFile(key, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > int64(limit) {
		return nil, errors.New("invalid staged object")
	}
	body, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > limit {
		return nil, errors.New("invalid staged object size")
	}
	if sync {
		if err := file.Sync(); err != nil {
			return nil, err
		}
	}
	return body, nil
}
