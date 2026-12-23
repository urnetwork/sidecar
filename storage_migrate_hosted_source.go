//go:build !sidecar_http && !ios_extension

// The hosted store's side of a whole move down, read as the copy reads a held store's snapshot (§11.13.1's copy row;
// §7.9's downgrade row): one stopped repo's objects over the hosted services, since no device holds that store.
//
//	repo/     the stopped repo's id, state, migration and floor, from gkm's migrate route
//	gkm/      the repo's forms, its groups' objects and its members' recovery wraps, by pages that name each object's
//	          size and SHA-256, and one at a time as stored; each body is checked against its listing before it is given
//	reseed/   the repo's kept boundaries, listed from evs's objects route alone
//
// The repo is stopped under this migration, so nothing it lists changes while it is read. A recovery wrap is asked for
// the members the network's verified log admits: a removed member's wraps open nothing its successor needs, and stay.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One stopped repo of the hosted store.
type storageHostedSource struct {
	migrationId Id
	repoId      Id
	networkId   Id
	genesis     []byte
	tip         *bridge.AuthPin
	time        time.Time
	members     []Id
	evs         *EvsClient
	gkm         *GkmApi
}

var _ StorageExportSource = (*storageHostedSource)(nil)
var _ storageGkmRecoveryPrefixes = (*storageHostedSource)(nil)

// The repo's source over evs and gkm, at the log state both stores hold.
func newStorageHostedSource(state *ConfigState, migrationId Id, repoId Id, evs *EvsClient, gkm *GkmApi, now time.Time) *storageHostedSource {
	return &storageHostedSource{
		migrationId: migrationId, repoId: repoId, networkId: state.NetworkId(), genesis: bytes.Clone(state.genesisChain[:]),
		tip: proto.Clone(state.Pin()).(*bridge.AuthPin), time: now, members: state.MemberIds(), evs: evs, gkm: gkm,
	}
}

// The network whose store stopped.
func (self *storageHostedSource) NetworkId() Id { return self.networkId }

// The log the store is of.
func (self *storageHostedSource) GenesisSha256() []byte { return bytes.Clone(self.genesis) }

// The position the store stopped at.
func (self *storageHostedSource) Tip() *bridge.AuthPin {
	return proto.Clone(self.tip).(*bridge.AuthPin)
}

// When it stopped.
func (self *storageHostedSource) Time() time.Time { return self.time }

// Each admitted member's wraps of the group.
func (self *storageHostedSource) recoveryPrefixes(groupId Id) []string {
	prefixes := make([]string, 0, len(self.members))
	for _, memberId := range self.members {
		prefixes = append(prefixes, "gkm/recovery/"+gkmPathId(memberId)+"/"+gkmPathId(groupId)+"/")
	}
	return prefixes
}

// The page of keyPrefix after after, whose size the service sets.
func (self *storageHostedSource) List(ctx context.Context, keyPrefix string, after string, _ int) ([]*StorageObject, string, bool, error) {
	if !strings.HasPrefix(keyPrefix, "gkm/") {
		return self.listEvs(ctx, keyPrefix, after)
	}
	query := url.Values{"prefix": {keyPrefix}}
	if after != "" {
		query.Set("after", after)
	}
	page := &protocol.EvsObjectsReply{}
	if err := self.gkm.migrateSource(ctx, self.migrationId, self.repoId, query, page); err != nil {
		return nil, "", false, err
	}
	objects := make([]*StorageObject, 0, len(page.GetObjects()))
	last := after
	for _, listed := range page.GetObjects() {
		object, err := storageHostedObject(listed)
		if err != nil {
			return nil, "", false, err
		}
		if !strings.HasPrefix(object.Key, keyPrefix) || object.Key <= last {
			return nil, "", false, fmt.Errorf("%w: the source listed %s out of order", ErrStorageMigrateMismatch, object.Key)
		}
		last = object.Key
		objects = append(objects, object)
	}
	if page.GetAfter() != "" && (page.GetAfter() != last || len(objects) == 0) {
		return nil, "", false, fmt.Errorf("%w: the source's list does not go on", ErrStorageMigrateMismatch)
	}
	return objects, page.GetAfter(), page.GetAfter() != "", nil
}

// Every evs object of the repo under keyPrefix, in one page: a repo keeps at most one such object a ref.
func (self *storageHostedSource) listEvs(ctx context.Context, keyPrefix string, after string) ([]*StorageObject, string, bool, error) {
	if after != "" || keyPrefix != "reseed/"+EvsKeyId(self.repoId)+"/" {
		return nil, "", false, fmt.Errorf("%w: the source lists no %s", ErrStorageMigrationIncomplete, keyPrefix)
	}
	objects := []*StorageObject{}
	err := storageMigrateListObjects(ctx, self.evs, self.repoId, func(listed *protocol.EvsListedObject) error {
		if !strings.HasPrefix(listed.GetKey(), "reseed/") {
			return nil
		}
		object, err := storageHostedObject(listed)
		if err == nil {
			objects = append(objects, object)
		}
		return err
	})
	return objects, "", false, err
}

// A listed object, whose hash and size its bytes are held to.
func storageHostedObject(listed *protocol.EvsListedObject) (*StorageObject, error) {
	if len(listed.GetSha256()) != sha256.Size || listed.GetKey() == "" {
		return nil, fmt.Errorf("%w: the source listed an object with no hash", ErrStorageMigrateMismatch)
	}
	return &StorageObject{Key: listed.GetKey(), ByteCount: int64(listed.GetByteCount()), Sha256: listed.GetSha256()}, nil
}

// The object at key: the stopped repo, or one gkm object, whose bytes its size and hash are taken from.
func (self *storageHostedSource) Stat(ctx context.Context, key string) (*StorageObject, error) {
	body, err := self.read(ctx, key)
	if gkmError, ok := GkmErrorOf(err); ok && gkmError.Status == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(body)
	return &StorageObject{Key: key, ByteCount: int64(len(body)), Sha256: digest[:]}, nil
}

// The object's bytes, refused where they are not the ones listed.
func (self *storageHostedSource) Open(ctx context.Context, object *StorageObject) (io.ReadCloser, error) {
	if object == nil {
		return nil, ErrBlobNotFound
	}
	body, err := self.read(ctx, object.Key)
	if gkmError, ok := GkmErrorOf(err); ok && gkmError.Status == http.StatusNotFound {
		return nil, errors.Join(ErrBlobNotFound, err)
	}
	if err != nil {
		return nil, err
	}
	if digest := sha256.Sum256(body); int64(len(body)) != object.ByteCount || !bytes.Equal(digest[:], object.Sha256) {
		return nil, fmt.Errorf("%w: %s changed at its source", ErrStorageMigrateMismatch, object.Key)
	}
	return io.NopCloser(bytes.NewReader(body)), nil
}

// One object's bytes.
func (self *storageHostedSource) read(ctx context.Context, key string) ([]byte, error) {
	if key == EvsRepoObjectKey(self.repoId) {
		repo := &protocol.EvsRepoObject{}
		if err := self.gkm.migrateSource(ctx, self.migrationId, self.repoId, url.Values{}, repo); err != nil {
			return nil, err
		}
		return proto.MarshalOptions{Deterministic: true}.Marshal(repo)
	}
	if !strings.HasPrefix(key, "gkm/") {
		return nil, fmt.Errorf("%w: the source serves no %s", ErrStorageMigrationIncomplete, key)
	}
	call, err := self.gkm.migrateSourceCall(self.migrationId, self.repoId, url.Values{"key": {key}})
	if err != nil {
		return nil, err
	}
	_, body, err := self.gkm.do(ctx, call)
	return body, err
}

// GET /gkm/repos/<id>/migrate (gkmservice's migrate_source.go) into reply.
func (self *GkmApi) migrateSource(ctx context.Context, migrationId Id, repoId Id, query url.Values, reply proto.Message) error {
	call, err := self.migrateSourceCall(migrationId, repoId, query)
	if err != nil {
		return err
	}
	return self.callMessage(ctx, call, reply)
}

// The route's call, a read that waits out the repo's settling and a busy gkm.
func (self *GkmApi) migrateSourceCall(migrationId Id, repoId Id, query url.Values) (*gkmCall, error) {
	scopes, err := self.scopesFor(&repoId, GkmScopeRoleAdmin)
	if err != nil {
		return nil, err
	}
	query.Set("migration", gkmUrlId(migrationId))
	return &gkmCall{
		route: "GET /gkm/repos/{repo_id}/migrate", method: http.MethodGet,
		path: "/gkm/repos/" + gkmUrlId(repoId) + "/migrate?" + query.Encode(), scopes: scopes, retry: true,
	}, nil
}
