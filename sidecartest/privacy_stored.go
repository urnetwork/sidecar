// §22.7's assertions on stored state (TEST-M2-09; R-TEST-3, I-1, I-2, D-KEYS-3; owner decisions 2, 136): what the
// stores may hold and who may write it, beside the scan for canaries and keys, which server's sidecart3.CaptureStores
// runs on T3's real stores (CC3).
//
//   - Every stored key is sealed, and what lies beside it names what gkm.proto names and nothing else (D-KEYS-3):
//     CheckStoredKeys reads every generation, delivery and recovery wrap in every metadata cluster. A generation is a
//     Signed GenRotate and a delivery a Signed ReaderWrap or DelegationWrap, each of what its path names, with no field
//     its message does not define; the key in a delivery, and a recovery wrap whole, are of HPKE-XWing's sealed length.
//     A key in the clear, or bytes that are none of these, fail.
//   - evs and gkm touch no Postgres and write Redis only in {scp_} hints, {wakeq_} wake entries, {nvb_} budget
//     reports, from M10 {evsd_} drop hints and the soft state {evsq_} {evsl_} {evsc_} {evsh_}, and only api
//     writes {acl_}e: StoredWriters wraps the host each service is built with, so the check knows the writer as it
//     writes, never after the fact. Tasks is the host's Postgres-backed service (it writes Postgres wherever a process
//     holds a pool, §19.4), so a restricted service's call of it is a Postgres touch.
//
// Safe for concurrent use.

package sidecartest

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// HPKE-XWing of a 32-byte key, as every delivery and recovery wrap carries one (§10.5): the encapsulation, the key and
// AES-128-GCM's tag.
const storedSealedKeyByteCount = 1120 + 32 + 16

// The paths of gkm's objects that carry a key or speak for one (sidecar/gkm_paths.go): gkm/<group_id>/gen/<g>,
// gkm/<group_id>/wrap/<g>/<c8>/<recipient>/<k8> and gkm/recovery/<member_id>/<group_id>/<g>/<c8>/<b8>.
var (
	storedGenerationKeyPattern = regexp.MustCompile(`^gkm/[^/]+/gen/([0-9]{20})$`)
	storedWrapKeyPattern       = regexp.MustCompile(`^gkm/([^/]+)/wrap/([0-9]{20})/([^/]+)/([sd]):([^/]+)/[^/]+$`)
	storedRecoveryKeyPattern   = regexp.MustCompile(`^gkm/recovery/[^/]+/[^/]+/[0-9]{20}/[^/]+/[^/]+$`)
)

// The tests that hold §22.7's two stored-state clauses (TEST-M2-10's registry): each assert on its mutants here, and
// on T3's real stores in server's sidecart3. A scenario that runs them on a flow's stores (TEST-M2-11) adds its own.
var (
	_ = RegisterPrivacyAssert("stored-keys", &PrivacyAssertTest{Repo: "sidecar", Package: "github.com/urnetwork/sidecar/sidecartest", Name: "TestSealedKeysPassTheStoredKeysAssertAndAKeyInTheClearFails"})
	_ = RegisterPrivacyAssert("stored-keys", &PrivacyAssertTest{Repo: "sidecar", Package: "github.com/urnetwork/sidecar/sidecartest", Name: "TestAStoredKeysStatementCarriesOnlyItsOwnFields"})
	_ = RegisterPrivacyAssert("stored-keys", &PrivacyAssertTest{Repo: "server", Package: "github.com/urnetwork/server/sidecart3", Name: "TestT3StoredKeysAreSealed", Tags: "sidecar_testhooks,sidecar_pending,sidecar_localstack"})
	_ = RegisterPrivacyAssert("store-writes", &PrivacyAssertTest{Repo: "sidecar", Package: "github.com/urnetwork/sidecar/sidecartest", Name: "TestAWriteToAnUnlistedFamilyFails"})
	_ = RegisterPrivacyAssert("store-writes", &PrivacyAssertTest{Repo: "sidecar", Package: "github.com/urnetwork/sidecar/sidecartest", Name: "TestOnlyApiWritesTheAclEpoch"})
	_ = RegisterPrivacyAssert("store-writes", &PrivacyAssertTest{Repo: "sidecar", Package: "github.com/urnetwork/sidecar/sidecartest", Name: "TestAPlantedPostgresTouchFromEvsFails"})
	_ = RegisterPrivacyAssert("store-writes", &PrivacyAssertTest{Repo: "server", Package: "github.com/urnetwork/server/sidecart3", Name: "TestT3APlantedPostgresTouchFromEvsFails", Tags: "sidecar_testhooks,sidecar_pending,sidecar_localstack"})
)

// A Redis family a service may write: keys whose hash tag starts with Tag and whose rest, past the tag, starts with
// Suffix.
type StoredRedisFamily struct {
	// The tag's first word with its underscore, "scp_" for {scp_<C>}ver.
	Tag string
	// What follows the tag, "e" for {acl_<network>}e; empty for any.
	Suffix string
	// What §22.7 calls it.
	Name string
}

// Whether key is of this family.
func (self *StoredRedisFamily) matches(key string) bool {
	tag, rest, ok := storedRedisTag(key)
	return ok && strings.HasPrefix(tag, self.Tag) && strings.HasPrefix(rest, self.Suffix)
}

func (self *StoredRedisFamily) String() string {
	return "{" + self.Tag + "}" + self.Suffix
}

// key's hash tag and what follows it, and whether it has one.
func storedRedisTag(key string) (string, string, bool) {
	if !strings.HasPrefix(key, "{") {
		return "", "", false
	}
	end := strings.IndexByte(key, '}')
	if end < 0 {
		return "", "", false
	}
	return key[1:end], key[end+1:], true
}

// What the stored-state asserts hold the stores and their writers to.
type StoredStateSettings struct {
	// The families each restricted service may write, by service: evs and gkm's, as §22.7 lists them. A service not
	// named here writes any family but another's owned one.
	ServiceFamilies map[string][]StoredRedisFamily
	// Families one service alone writes, by its name: api's {acl_}e (§7.9).
	OwnedFamilies map[string][]StoredRedisFamily
	// Services that touch no Postgres: evs and gkm (owner decisions 2, 136).
	NoPostgresServices []string
	// How many keys one LIST of a metadata cluster asks for: 1,000. Positive.
	ListPageCount int
	// The longest generation, delivery or recovery wrap read: 1 MiB, past any one's few KiB. Positive.
	MaxKeyObjectByteCount int64
}

func DefaultStoredStateSettings() *StoredStateSettings {
	evsAndGkm := []StoredRedisFamily{
		{Tag: "scp_", Name: "hints"},
		{Tag: "wakeq_", Name: "wake entries (§18.7)"},
		{Tag: "nvb_", Name: "budget reports (§11.13)"},
		{Tag: "evsd_", Name: "drop hints, from M10 (§11.13)"},
		{Tag: "evsq_", Name: "soft state"},
		{Tag: "evsl_", Name: "soft state"},
		{Tag: "evsc_", Name: "soft state"},
		{Tag: "evsh_", Name: "soft state"},
	}
	return &StoredStateSettings{
		ServiceFamilies:       map[string][]StoredRedisFamily{"evs": evsAndGkm, "gkm": evsAndGkm},
		OwnedFamilies:         map[string][]StoredRedisFamily{"api": {{Tag: "acl_", Suffix: "e", Name: "the projection's epoch (§7.9)"}}},
		NoPostgresServices:    []string{"evs", "gkm"},
		ListPageCount:         1000,
		MaxKeyObjectByteCount: 1024 * 1024,
	}
}

// Every stored key in blobs' metadata clusters held to §22.7's assert: each generation and delivery decodes as
// what its path names and holds no field its message does not define, and each delivery and recovery wrap carries its
// key sealed. Reads go under InspectContext, so they take no plan. Each finding names its object; an error
// is a store that could not be read, which is no pass.
func CheckStoredKeys(ctx context.Context, blobs sidecar.BlobStore, settings *StoredStateSettings) ([]string, error) {
	if settings == nil {
		settings = DefaultStoredStateSettings()
	}
	ctx = InspectContext(ctx)
	findings := []string{}
	for _, clusterId := range blobs.MetadataClusterIds() {
		cluster, err := blobs.Cluster(clusterId)
		if err != nil {
			return nil, err
		}
		startAfter := ""
		for {
			objects, more, err := cluster.List(ctx, "gkm/", startAfter, settings.ListPageCount)
			if err != nil {
				return nil, fmt.Errorf("listing cluster %s: %w", clusterId, err)
			}
			for _, object := range objects {
				startAfter = object.Key
				problemsOf := storedKeyProblems(object.Key)
				if problemsOf == nil {
					continue
				}
				body, err := storedRead(ctx, cluster, object.Key, settings.MaxKeyObjectByteCount)
				if errors.Is(err, sidecar.ErrBlobNotFound) {
					// retention or a shred took it since the LIST
					continue
				}
				if err != nil {
					return nil, err
				}
				for _, problem := range problemsOf(body) {
					findings = append(findings, fmt.Sprintf("cluster %s %s: %s", clusterId, object.Key, problem))
				}
			}
			if !more {
				break
			}
		}
	}
	return findings, nil
}

// An object's bytes, up to limit, past which it fails.
func storedRead(ctx context.Context, cluster sidecar.BlobCluster, key string, limit int64) ([]byte, error) {
	object, err := cluster.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	defer object.Body.Close()
	body, err := io.ReadAll(io.LimitReader(object.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if limit < int64(len(body)) {
		return nil, fmt.Errorf("%s holds over %d bytes", key, limit)
	}
	return body, nil
}

// What breaks the assert in the bytes under key, by its path, or nil for a path of no key object.
func storedKeyProblems(key string) func(body []byte) []string {
	if parts := storedGenerationKeyPattern.FindStringSubmatch(key); parts != nil {
		return func(body []byte) []string {
			rotate := &protocol.GenRotate{}
			problems := storedSignedProblems(body, bridge.SignedType_SIGNED_GEN_ROTATE, rotate)
			if len(problems) != 0 {
				return problems
			}
			// a re-formed group's gen/ holds the generations its ladder carried as the group before it signed them
			return storedPlaceProblems(parts[1], "", rotate.GetGeneration(), rotate.GetCommitment())
		}
	}
	if parts := storedWrapKeyPattern.FindStringSubmatch(key); parts != nil {
		return func(body []byte) []string {
			var problems []string
			var delivery *protocol.KeyDelivery
			if parts[4] == "s" {
				wrap := &protocol.ReaderWrap{}
				problems = storedSignedProblems(body, bridge.SignedType_SIGNED_READER_WRAP, wrap)
				delivery = wrap.GetWrap()
			} else {
				wrap := &protocol.DelegationWrap{}
				problems = storedSignedProblems(body, bridge.SignedType_SIGNED_DELEGATION_WRAP, wrap)
				delivery = wrap.GetWrap()
			}
			if len(problems) != 0 {
				return problems
			}
			if delivery == nil {
				return []string{"a wrap with no KeyDelivery"}
			}
			problems = append(problems, storedFieldProblems("its KeyDelivery", delivery)...)
			if groupId := hex.EncodeToString(delivery.GetGroupId()); groupId != parts[1] {
				problems = append(problems, fmt.Sprintf("its group is %s", groupId))
			}
			problems = append(problems, storedPlaceProblems(parts[2], parts[3], delivery.GetGeneration(), delivery.GetCommitment())...)
			if recipient := hex.EncodeToString(delivery.GetRecipient()); recipient != parts[5] {
				problems = append(problems, fmt.Sprintf("its recipient is %s", recipient))
			}
			return append(problems, storedCiphertextProblems(delivery.GetCiphertext())...)
		}
	}
	if storedRecoveryKeyPattern.MatchString(key) {
		return storedCiphertextProblems
	}
	return nil
}

// Decodes a stored Signed of signedType into message: what breaks the assert where it is none, or carries a field its
// messages do not define.
func storedSignedProblems(body []byte, signedType bridge.SignedType, message proto.Message) []string {
	name := message.ProtoReflect().Descriptor().Name()
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(body, signed); err != nil {
		return []string{fmt.Sprintf("no Signed: %v", err)}
	}
	if bridge.SignedType(signed.GetType()) != signedType {
		return []string{fmt.Sprintf("a Signed of type %d, not a %s", signed.GetType(), name)}
	}
	if err := proto.Unmarshal(signed.GetBody(), message); err != nil {
		return []string{fmt.Sprintf("no %s: %v", name, err)}
	}
	return append(storedFieldProblems("its Signed", signed), storedFieldProblems("its "+string(name), message)...)
}

// What a stored statement says of another generation than its path's: its number and, where the path names one, its
// commitment by the first 8 bytes, c8.
func storedPlaceProblems(number string, c8 string, generation uint64, commitment []byte) []string {
	problems := []string{}
	if named, err := strconv.ParseUint(number, 10, 64); err != nil || named != generation {
		problems = append(problems, fmt.Sprintf("its generation is %d", generation))
	}
	if named, err := hex.DecodeString(c8); err != nil || !bytes.HasPrefix(commitment, named) {
		problems = append(problems, fmt.Sprintf("its commitment is %x", commitment))
	}
	return problems
}

// What is wrong with a wrap's sealed key: any length but HPKE-XWing's of a 32-byte key.
func storedCiphertextProblems(ciphertext []byte) []string {
	if len(ciphertext) == storedSealedKeyByteCount {
		return nil
	}
	return []string{fmt.Sprintf("its key is %d bytes, no key sealed to a recipient", len(ciphertext))}
}

// What a stored message carries beyond the fields it defines.
func storedFieldProblems(what string, message proto.Message) []string {
	if unknown := message.ProtoReflect().GetUnknown(); 0 < len(unknown) {
		return []string{fmt.Sprintf("%s carries %d bytes beyond its own fields", what, len(unknown))}
	}
	return nil
}

// The objects of one new group's first generation as gkm stores them, for a test of the assert.
type StoredKeyObjects struct {
	Generation     *StoredKeyObject
	ReaderWrap     *StoredKeyObject
	DelegationWrap *StoredKeyObject
	RecoveryWrap   *StoredKeyObject
}

type StoredKeyObject struct {
	Key  string
	Body []byte
}

func (self *StoredKeyObjects) All() []*StoredKeyObject {
	return []*StoredKeyObject{self.Generation, self.ReaderWrap, self.DelegationWrap, self.RecoveryWrap}
}

// A generation signed by a signer of its own, its key sealed to a reader's, a Delegation's and a recovery key, none of
// which is kept.
func NewStoredKeyObjects() (*StoredKeyObjects, error) {
	signer := NewFakeGkmSigner()
	groupId := sidecar.NewId()
	digest := bytes.Repeat([]byte{7}, 32)
	key, rotate, err := sidecar.NewGkmFirstGeneration(sidecar.NewId(), groupId, &sidecar.GkmGenerationArgs{
		Cause: sidecar.GkmCauseRequest, Auth: &bridge.AuthPin{Version: 1, Chain: digest}, Time: DefaultClockStart(), HoldersSha256: digest,
	})
	if err != nil {
		return nil, err
	}
	signedObject := func(signed *bridge.Signed, path string) (*StoredKeyObject, error) {
		body, err := proto.Marshal(signed)
		return &StoredKeyObject{Key: path, Body: body}, err
	}
	publicKey := func() ([]byte, error) {
		privateKey, err := hpke.MLKEM768X25519().GenerateKey()
		if err != nil {
			return nil, err
		}
		return privateKey.PublicKey().Bytes(), nil
	}
	objects := &StoredKeyObjects{}
	signedRotate, err := sidecar.SignGenRotate(rotate, signer.Sign)
	if err != nil {
		return nil, err
	}
	if objects.Generation, err = signedObject(signedRotate, sidecar.GkmGenerationPath(groupId, key.Generation())); err != nil {
		return nil, err
	}
	wrap := func(wrapType sidecar.GkmWrapType, recipient []byte) (*StoredKeyObject, error) {
		recipientKey, err := publicKey()
		if err != nil {
			return nil, err
		}
		delivery, err := sidecar.SealGkmDelivery(key, &sidecar.GkmDeliveryArgs{
			GroupId: groupId, Type: wrapType, Recipient: recipient, RecipientPublicKey: recipientKey, Kind: sidecar.GkmDeliveryStaged,
		})
		if err != nil {
			return nil, err
		}
		signed, err := sidecar.SignGkmDelivery(delivery, wrapType, signer.Sign)
		if err != nil {
			return nil, err
		}
		path, err := sidecar.GkmDeliveryPath(groupId, &sidecar.GkmDelivery{Signed: signed, SignerId: signer.SidecarId, Type: wrapType, Body: delivery})
		if err != nil {
			return nil, err
		}
		return signedObject(signed, path)
	}
	if objects.ReaderWrap, err = wrap(sidecar.GkmWrapTypeReader, sidecar.NewId().Bytes()); err != nil {
		return nil, err
	}
	if objects.DelegationWrap, err = wrap(sidecar.GkmWrapTypeDelegation, digest); err != nil {
		return nil, err
	}
	recoveryKey, err := publicKey()
	if err != nil {
		return nil, err
	}
	memberId := sidecar.NewId()
	ciphertext, err := sidecar.SealGkmRecoveryWrap(key, &sidecar.GkmRecoveryArgs{
		MemberId: memberId, GroupId: groupId, RecoveryPublicKey: recoveryKey, BindingKeySha256: digest,
	})
	if err != nil {
		return nil, err
	}
	path, err := sidecar.GkmRecoveryWrapPath(memberId, groupId, key.Generation(), key.Commitment(), digest)
	if err != nil {
		return nil, err
	}
	objects.RecoveryWrap = &StoredKeyObject{Key: path, Body: ciphertext}
	return objects, nil
}

// One write a service made to Redis.
type storedRedisWrite struct {
	service string
	op      string
	key     string
}

// One call of a Postgres-backed host service a service made.
type storedPostgresTouch struct {
	service string
	call    string
}

// What each service wrote to the stores, as the hosts StoredWriters gave them told it.
type StoredWriters struct {
	settings *StoredStateSettings

	stateLock       sync.Mutex
	redisWrites     []*storedRedisWrite
	postgresTouches []*storedPostgresTouch
}

// settings nil takes the defaults.
func NewStoredWriters(settings *StoredStateSettings) *StoredWriters {
	if settings == nil {
		settings = DefaultStoredStateSettings()
	}
	return &StoredWriters{settings: settings}
}

// host as service is built with it: its Redis's writes are recorded as service's, and so is each call of its Tasks,
// the host's Postgres-backed service. Every other field is host's.
func (self *StoredWriters) Host(service string, host *sidecar.ServiceHost) *sidecar.ServiceHost {
	hostCopy := *host
	if host.Redis != nil {
		hostCopy.Redis = &storedWriterRedis{redis: host.Redis, writers: self, service: service}
	}
	if host.Tasks != nil {
		hostCopy.Tasks = &storedWriterTasks{tasks: host.Tasks, writers: self, service: service}
	}
	return &hostCopy
}

func (self *StoredWriters) redisWrite(service string, op string, keys []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, key := range keys {
		self.redisWrites = append(self.redisWrites, &storedRedisWrite{service: service, op: op, key: key})
	}
}

func (self *StoredWriters) postgresTouch(service string, call string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.postgresTouches = append(self.postgresTouches, &storedPostgresTouch{service: service, call: call})
}

// Each write or touch that breaks §22.7's assert, naming the service, the call and the key, the first of each
// service, operation and family alone.
func (self *StoredWriters) Check() []string {
	var redisWrites []*storedRedisWrite
	var postgresTouches []*storedPostgresTouch
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		redisWrites = slices.Clone(self.redisWrites)
		postgresTouches = slices.Clone(self.postgresTouches)
	}()
	findings := []string{}
	seen := map[string]bool{}
	note := func(seenKey string, finding string) {
		if !seen[seenKey] {
			seen[seenKey] = true
			findings = append(findings, finding)
		}
	}
	for _, touch := range postgresTouches {
		if slices.Contains(self.settings.NoPostgresServices, touch.service) {
			note(touch.service+" "+touch.call, fmt.Sprintf("%s touched Postgres: %s, a Postgres-backed host service, which no %s process holds (owner decisions 2, 136)", touch.service, touch.call, touch.service))
		}
	}
	for _, write := range redisWrites {
		tag, _, _ := storedRedisTag(write.key)
		for owner, families := range self.settings.OwnedFamilies {
			for _, family := range families {
				if owner != write.service && family.matches(write.key) {
					note(write.service+" "+write.op+" "+family.String(), fmt.Sprintf("%s wrote %s by %s, which %s alone writes: %s", write.service, write.key, write.op, owner, family.String()))
				}
			}
		}
		families, restricted := self.settings.ServiceFamilies[write.service]
		if !restricted {
			continue
		}
		allowed := slices.ContainsFunc(families, func(family StoredRedisFamily) bool { return family.matches(write.key) })
		if !allowed {
			note(write.service+" "+write.op+" "+tag, fmt.Sprintf("%s wrote %s by %s, outside the families §22.7 lets it write", write.service, write.key, write.op))
		}
	}
	return findings
}

// sidecar.Redis that records each write as its service's, then makes it.
type storedWriterRedis struct {
	redis   sidecar.Redis
	writers *StoredWriters
	service string
}

var _ sidecar.Redis = (*storedWriterRedis)(nil)

func (self *storedWriterRedis) wrote(op string, keys ...string) {
	self.writers.redisWrite(self.service, op, keys)
}

func (self *storedWriterRedis) Get(ctx context.Context, key string) ([]byte, bool, error) {
	return self.redis.Get(ctx, key)
}

func (self *storedWriterRedis) GetMany(ctx context.Context, keys []string) ([][]byte, error) {
	return self.redis.GetMany(ctx, keys)
}

func (self *storedWriterRedis) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	self.wrote("set", key)
	return self.redis.Set(ctx, key, value, ttl)
}

func (self *storedWriterRedis) SetIfAbsent(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	self.wrote("setnx", key)
	return self.redis.SetIfAbsent(ctx, key, value, ttl)
}

func (self *storedWriterRedis) CompareAndSet(ctx context.Context, key string, expected []byte, value []byte, ttl time.Duration) (bool, error) {
	self.wrote("cas", key)
	return self.redis.CompareAndSet(ctx, key, expected, value, ttl)
}

func (self *storedWriterRedis) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	self.wrote("cad", key)
	return self.redis.CompareAndDelete(ctx, key, expected)
}

func (self *storedWriterRedis) Increment(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	self.wrote("incr", key)
	return self.redis.Increment(ctx, key, ttl)
}

func (self *storedWriterRedis) Delete(ctx context.Context, keys []string) error {
	self.wrote("del", keys...)
	return self.redis.Delete(ctx, keys)
}

func (self *storedWriterRedis) Expire(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	self.wrote("expire", key)
	return self.redis.Expire(ctx, key, ttl)
}

func (self *storedWriterRedis) HashGet(ctx context.Context, key string, field string) ([]byte, bool, error) {
	return self.redis.HashGet(ctx, key, field)
}

func (self *storedWriterRedis) HashGetAll(ctx context.Context, key string) (map[string][]byte, error) {
	return self.redis.HashGetAll(ctx, key)
}

func (self *storedWriterRedis) HashSet(ctx context.Context, key string, fieldValues map[string][]byte) error {
	self.wrote("hset", key)
	return self.redis.HashSet(ctx, key, fieldValues)
}

func (self *storedWriterRedis) HashDelete(ctx context.Context, key string, fields []string) error {
	self.wrote("hdel", key)
	return self.redis.HashDelete(ctx, key, fields)
}

func (self *storedWriterRedis) HashExpire(ctx context.Context, key string, fields []string, ttl time.Duration) error {
	self.wrote("hexpire", key)
	return self.redis.HashExpire(ctx, key, fields, ttl)
}

func (self *storedWriterRedis) StreamAdd(ctx context.Context, key string, maxLength int64, fieldValues map[string][]byte) (string, error) {
	self.wrote("xadd", key)
	return self.redis.StreamAdd(ctx, key, maxLength, fieldValues)
}

func (self *storedWriterRedis) StreamRange(ctx context.Context, key string, afterEntryId string, count int64) ([]*sidecar.RedisStreamEntry, error) {
	return self.redis.StreamRange(ctx, key, afterEntryId, count)
}

func (self *storedWriterRedis) StreamGroupCreate(ctx context.Context, key string, group string) error {
	self.wrote("xgroup", key)
	return self.redis.StreamGroupCreate(ctx, key, group)
}

// A group read moves the group's pending list, so it writes.
func (self *storedWriterRedis) StreamGroupRead(ctx context.Context, key string, group string, consumer string, count int64, block time.Duration) ([]*sidecar.RedisStreamEntry, error) {
	self.wrote("xreadgroup", key)
	return self.redis.StreamGroupRead(ctx, key, group, consumer, count, block)
}

func (self *storedWriterRedis) StreamGroupAck(ctx context.Context, key string, group string, entryIds []string) error {
	self.wrote("xack", key)
	return self.redis.StreamGroupAck(ctx, key, group, entryIds)
}

func (self *storedWriterRedis) StreamGroupClaim(ctx context.Context, key string, group string, consumer string, minIdle time.Duration, cursor string, count int64) ([]*sidecar.RedisStreamEntry, string, error) {
	self.wrote("xautoclaim", key)
	return self.redis.StreamGroupClaim(ctx, key, group, consumer, minIdle, cursor, count)
}

// A script may write every key it names, so each counts as written.
func (self *storedWriterRedis) RunScript(ctx context.Context, script *sidecar.RedisScript, keys []string, args []string) (*sidecar.RedisReply, error) {
	name := ""
	if script != nil {
		name = script.Name
	}
	self.wrote("script:"+name, keys...)
	return self.redis.RunScript(ctx, script, keys, args)
}

func (self *storedWriterRedis) AddKeyEventCallback(keyPattern string, callback sidecar.RedisKeyEventFunction) (func(), error) {
	return self.redis.AddKeyEventCallback(keyPattern, callback)
}

// sidecar.Tasks that records each call as its service's Postgres touch, then makes it.
type storedWriterTasks struct {
	tasks   sidecar.Tasks
	writers *StoredWriters
	service string
}

var _ sidecar.Tasks = (*storedWriterTasks)(nil)

// Binding a job writes nothing, so it is no touch.
func (self *storedWriterTasks) Register(name string, function sidecar.TaskFunction) {
	self.tasks.Register(name, function)
}

func (self *storedWriterTasks) Schedule(ctx context.Context, request *sidecar.TaskRequest) error {
	call := "Tasks.Schedule"
	if request != nil {
		call += " " + request.Name
	}
	self.writers.postgresTouch(self.service, call)
	return self.tasks.Schedule(ctx, request)
}
