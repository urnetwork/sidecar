//go:build !sidecar_http

// gkm's routes as the group flows' tests need them (sidecar.GkmGroupApi): one store every device's api shares, each
// object an If-None-Match create as gkm's is, with the winner on a 412 or 409, and faults a test plants before or
// after a call, so a kill and a lost answer are deterministic. It runs none of gkm's own checks, which gkmservice's
// tests hold; a keychain over a map stands in for keychain.ur.

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A SidecarSecrets over a map.
type gkmFakeSecrets struct {
	stateLock  sync.Mutex
	nameValues map[string][]byte
	// a kill before a write, where it answers an error; nil for none
	beforePut func(name string) error
}

func newGkmFakeSecrets() *gkmFakeSecrets {
	return &gkmFakeSecrets{nameValues: map[string][]byte{}}
}

func (self *gkmFakeSecrets) Get(name string) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	value, ok := self.nameValues[name]
	if !ok {
		return nil, sidecar.ErrSidecarStoreAbsent
	}
	return bytes.Clone(value), nil
}

func (self *gkmFakeSecrets) Put(name string, value []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.beforePut != nil {
		if err := self.beforePut(name); err != nil {
			return err
		}
	}
	self.nameValues[name] = bytes.Clone(value)
	return nil
}

func (self *gkmFakeSecrets) Delete(name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.nameValues, name)
	return nil
}

func (self *gkmFakeSecrets) List(prefix string) ([]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := []string{}
	for name := range self.nameValues {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// One stored epoch.
type gkmFakeEpoch struct {
	object *protocol.GkmEpochObject
}

// Everything gkm holds in a test.
type gkmFakeStore struct {
	t     *testing.T
	clock sidecar.Clock

	stateLock sync.Mutex
	// each call, in order: "<sidecar label>:<route>"
	calls []string
	// a fault a test planted, by route: before it acts, a kill before the write; after it, a lost answer
	beforeFaults map[string]int
	afterFaults  map[string]int
	// a refusal gkm answers once at a route, in place of acting
	routeRefusals map[string]int
	// how many more times a planted refusal answers past its first
	routeRefusalCounts map[string]int
	// a status gkm answers once to every item of a device's next call of a batch route, in place of acting on them, by
	// "<sidecar label>:<route>": a check of gkm's own refusing each item, as gkmservice's tests hold them
	itemRefusals map[string]int
	// gkm stopped: every call fails as a transport would (KF7)
	down bool
	// what a call answers while gkm is stopped, in place of the transport's fault: a store's holder that is away
	holderAway error
	// a repo on the move: this store holds its gkm objects in part, so a pinned read answers 503
	inPart bool
	// the lb's own answer a test planted at a route, a 502 or 504, once each (QD-876): in place of gkm acting, both of
	// nginx's tries having failed, or after gkm acted, the block having died once it wrote
	lbBeforeStatuses map[string][]int
	lbAfterStatuses  map[string][]int
	// the lb answers every call with this status, gkm's blocks gone behind it; 0 for none
	lbStatus int
	// what a test runs once just before the next call of a route acts, with no lock held: another device's flow, so
	// two race at one object in the order the test chose
	routeHooks map[string]func()
	// what a test reads of each creation as it is sent, before anything planted answers it; nil for none
	onCreate func(request *protocol.GkmGroupCreateRequest)

	groupOwnerRepoIds map[sidecar.Id]sidecar.Id
	repoForms         map[sidecar.Id][]*bridge.Signed
	groupGenerations  map[sidecar.Id][]*bridge.Signed
	groupEpochs       map[sidecar.Id][]*protocol.GkmEpochObject
	pathWraps         map[string][]byte
	pathRecoveryWraps map[string][]byte
	readerKeys        map[sidecar.Id]*bridge.Signed
	keyPackages       map[sidecar.Id][]*sidecar.MlsKeyPackage
	groupWelcomes     map[string][]byte
	groupInfos        map[sidecar.Id]*protocol.GkmGroupInfoObject
	welcomeEntries    map[sidecar.Id][]*protocol.GkmWelcomeEntry
	// each forwarding Delegation's reader key object, by delegation_id, as a test planted it: gkm's checks of its
	// upload are gkmservice's tests'
	delegationKeys map[string][]byte
	// every late ask: "<recipient>:<g>"
	lateAsks []string
	// every group-info want, by the epoch asked for, in order
	groupInfoWants []uint64
	// epochs below this are pruned: Epochs serves none of them
	prunedBelowEpoch uint64
}

func newGkmFakeStore(t *testing.T, clock sidecar.Clock) *gkmFakeStore {
	return &gkmFakeStore{
		t:                  t,
		clock:              clock,
		beforeFaults:       map[string]int{},
		afterFaults:        map[string]int{},
		lbBeforeStatuses:   map[string][]int{},
		lbAfterStatuses:    map[string][]int{},
		routeRefusals:      map[string]int{},
		routeRefusalCounts: map[string]int{},
		itemRefusals:       map[string]int{},
		groupInfos:         map[sidecar.Id]*protocol.GkmGroupInfoObject{},
		routeHooks:         map[string]func(){},
		groupOwnerRepoIds:  map[sidecar.Id]sidecar.Id{},
		repoForms:          map[sidecar.Id][]*bridge.Signed{},
		groupGenerations:   map[sidecar.Id][]*bridge.Signed{},
		groupEpochs:        map[sidecar.Id][]*protocol.GkmEpochObject{},
		pathWraps:          map[string][]byte{},
		pathRecoveryWraps:  map[string][]byte{},
		readerKeys:         map[sidecar.Id]*bridge.Signed{},
		keyPackages:        map[sidecar.Id][]*sidecar.MlsKeyPackage{},
		delegationKeys:     map[string][]byte{},
		groupWelcomes:      map[string][]byte{},
		welcomeEntries:     map[sidecar.Id][]*protocol.GkmWelcomeEntry{},
	}
}

// The error a planted kill returns: the process died before or after the call, as its caller sees it.
var errGkmFakeFault = errors.New("fake gkm: a planted fault")

// Plants a fault that fires once at the next call of route: before it acts when before, else after it has.
func (self *gkmFakeStore) plant(route string, before bool) {
	self.plantCount(route, before, 1)
}

// Plants a fault that fires at each of the next count calls of route.
func (self *gkmFakeStore) plantCount(route string, before bool, count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if before {
		self.beforeFaults[route] += count
	} else {
		self.afterFaults[route] += count
	}
}

// Has gkm answer status once at the next call of route, in place of acting.
func (self *gkmFakeStore) refuseOnce(route string, status int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.routeRefusals[route] = status
}

// Has gkm answer status at each of the next count calls of route, in place of acting.
func (self *gkmFakeStore) refuseTimes(route string, status int, count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.routeRefusals[route] = status
	self.routeRefusalCounts[route] = count - 1
}

// Has gkm answer status to every item of the next call of route by the device labelled label, in place of acting on
// them: a batch route's per-item refusal, as gkm's 409 to a STAGED delivery once its generation is claimed.
func (self *gkmFakeStore) refuseItemsOnce(label string, route string, status int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.itemRefusals[label+":"+route] = status
}

// Has the lb answer status, its own 502 or 504, once at the next call of route: in place of gkm acting when before,
// else after gkm has acted, so the write stands and its answer is the lb's.
func (self *gkmFakeStore) plantLb(route string, status int, before bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if before {
		self.lbBeforeStatuses[route] = append(self.lbBeforeStatuses[route], status)
	} else {
		self.lbAfterStatuses[route] = append(self.lbAfterStatuses[route], status)
	}
}

// Has the lb answer every call with status, its own 502 or 504, gkm acting on none; 0 ends it.
func (self *gkmFakeStore) setLb(status int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lbStatus = status
}

// Stops gkm, or starts it again.
func (self *gkmFakeStore) setDown(down bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.down = down
}

// Stops gkm as a store's holder that is away does, each call answering err.
func (self *gkmFakeStore) setHolderAway(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.down, self.holderAway = true, err
}

// Runs hook once, just before the next call of route by the device labelled label acts.
func (self *gkmFakeStore) plantHook(label string, route string, hook func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.routeHooks[label+":"+route] = hook
}

// How many calls of route the store has seen.
func (self *gkmFakeStore) callCount(route string) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := 0
	for _, call := range self.calls {
		if strings.HasSuffix(call, ":"+route) {
			count += 1
		}
	}
	return count
}

// The newest generation a group holds, 0 for none.
func (self *gkmFakeStore) newestGeneration(groupId sidecar.Id) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return uint64(len(self.groupGenerations[groupId]))
}

// The newest epoch a group holds; false for a group with none.
func (self *gkmFakeStore) newestEpoch(groupId sidecar.Id) (uint64, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	epochs := self.groupEpochs[groupId]
	return uint64(len(epochs)) - 1, 0 < len(epochs)
}

// The wrap paths a group holds for one generation, sorted.
func (self *gkmFakeStore) wrapPaths(groupId sidecar.Id, generation uint64) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	prefix := sidecar.GkmGenerationPath(groupId, generation)
	prefix = strings.Replace(prefix, "/gen/", "/wrap/", 1) + "/"
	paths := []string{}
	for path := range self.pathWraps {
		if strings.HasPrefix(path, prefix) {
			paths = append(paths, path)
		}
	}
	slices.Sort(paths)
	return paths
}

// The recovery wrap paths the store holds for one group and generation.
func (self *gkmFakeStore) recoveryWrapPaths(groupId sidecar.Id, generation uint64) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	paths := []string{}
	for path := range self.pathRecoveryWraps {
		if strings.Contains(path, "/"+hex.EncodeToString(groupId.Bytes())+"/"+fmt.Sprintf("%020d", generation)+"/") {
			paths = append(paths, path)
		}
	}
	slices.Sort(paths)
	return paths
}

// One device's api on the store.
type gkmFakeApi struct {
	store     *gkmFakeStore
	label     string
	sidecarId sidecar.Id
}

var _ sidecar.GkmGroupApi = (*gkmFakeApi)(nil)

func (self *gkmFakeStore) api(label string, sidecarId sidecar.Id) *gkmFakeApi {
	return &gkmFakeApi{store: self, label: label, sidecarId: sidecarId}
}

// Runs one call under the store's lock, between its planted faults.
func (self *gkmFakeApi) call(route string, act func() error) error {
	store := self.store
	var hook func()
	func() {
		store.stateLock.Lock()
		defer store.stateLock.Unlock()
		hook = store.routeHooks[self.label+":"+route]
		delete(store.routeHooks, self.label+":"+route)
	}()
	if hook != nil {
		hook()
	}
	store.stateLock.Lock()
	defer store.stateLock.Unlock()
	store.calls = append(store.calls, self.label+":"+route)
	if store.down {
		if store.holderAway != nil {
			return store.holderAway
		}
		return errGkmFakeFault
	}
	if store.lbStatus != 0 {
		return gkmFakeLbAnswer(store.lbStatus)
	}
	if 0 < store.beforeFaults[route] {
		store.beforeFaults[route] -= 1
		return errGkmFakeFault
	}
	if statuses := store.lbBeforeStatuses[route]; 0 < len(statuses) {
		store.lbBeforeStatuses[route] = statuses[1:]
		return gkmFakeLbAnswer(statuses[0])
	}
	if status, ok := store.routeRefusals[route]; ok {
		if 0 < store.routeRefusalCounts[route] {
			store.routeRefusalCounts[route] -= 1
		} else {
			delete(store.routeRefusals, route)
		}
		return gkmFakeRefusal(status, nil)
	}
	if err := act(); err != nil {
		return err
	}
	if 0 < store.afterFaults[route] {
		store.afterFaults[route] -= 1
		return errGkmFakeFault
	}
	if statuses := store.lbAfterStatuses[route]; 0 < len(statuses) {
		store.lbAfterStatuses[route] = statuses[1:]
		return gkmFakeLbAnswer(statuses[0])
	}
	return nil
}

// The lb's own answer of status as the client reads it off its transport: nginx's error page, which GkmApi's mapping
// turns into the error its callers see (QD-876).
func gkmFakeLbAnswer(status int) error {
	text := fmt.Sprintf("%d %s", status, http.StatusText(status))
	page := "<html>\r\n<head><title>" + text + "</title></head>\r\n<body>\r\n<center><h1>" + text + "</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
	return sidecar.GkmAnswerError(status, http.Header{"Content-Type": {"text/html"}}, []byte(page))
}

// gkm's refusal with status, carrying a winner's bytes.
func gkmFakeRefusal(status int, winner proto.Message) error {
	refusal := &sidecar.GkmError{Status: status}
	if winner != nil {
		refusal.Winner, _ = proto.MarshalOptions{Deterministic: true}.Marshal(winner)
	}
	return refusal
}

func (self *gkmFakeApi) CreateGroup(ctx context.Context, repoId sidecar.Id, request *protocol.GkmGroupCreateRequest) error {
	if self.store.onCreate != nil {
		self.store.onCreate(request)
	}
	return self.call("CreateGroup", func() error {
		store := self.store
		form := &protocol.GroupForm{}
		if err := proto.Unmarshal(request.GetForm().GetBody(), form); err != nil {
			return gkmFakeRefusal(http.StatusBadRequest, nil)
		}
		groupId := sidecar.Id(form.GetGroupId())
		rotate := &protocol.GenRotate{}
		if err := proto.Unmarshal(request.GetGenRotate().GetBody(), rotate); err != nil {
			return gkmFakeRefusal(http.StatusBadRequest, nil)
		}
		// gen/1's time is held to gkm's clock, but for one that stands with these bytes
		generations := store.groupGenerations[groupId]
		if stands := 0 < len(generations) && proto.Equal(generations[0], request.GetGenRotate()); !stands &&
			sidecar.GkmClockSkew < store.clock.Now().Sub(time.UnixMilli(rotate.GetTimeMs())).Abs() {
			return gkmFakeRefusal(http.StatusForbidden, nil)
		}
		// the owner marker first: a group belongs to one repo
		if ownerRepoId, taken := store.groupOwnerRepoIds[groupId]; taken && ownerRepoId != repoId {
			return gkmFakeRefusal(http.StatusConflict, nil)
		}
		store.groupOwnerRepoIds[groupId] = repoId
		if forms := store.repoForms[repoId]; len(forms) == 0 {
			store.repoForms[repoId] = []*bridge.Signed{request.GetForm()}
		} else if !proto.Equal(forms[0], request.GetForm()) {
			return gkmFakeRefusal(http.StatusConflict, forms[0])
		}
		epochZero := &protocol.GkmEpochObject{
			Header:              &protocol.GkmCommitHeader{Generation: 1, Auth: rotate.GetAuth()},
			Uploader:            self.sidecarId.Bytes(),
			TimeMs:              store.clock.Now().UnixMilli(),
			GenWrap:             request.GetGenWrap(),
			SealedGroupInfo:     request.GetSealedGroupInfo(),
			GroupInfoGeneration: 1,
			CipherSuite:         request.GetCipherSuite(),
		}
		if epochs := store.groupEpochs[groupId]; len(epochs) == 0 {
			store.groupEpochs[groupId] = []*protocol.GkmEpochObject{epochZero}
		} else if !bytes.Equal(epochs[0].GetGenWrap(), epochZero.GetGenWrap()) || !bytes.Equal(epochs[0].GetSealedGroupInfo(), epochZero.GetSealedGroupInfo()) {
			return gkmFakeRefusal(http.StatusConflict, epochs[0])
		}
		if len(generations) == 0 {
			store.groupGenerations[groupId] = []*bridge.Signed{request.GetGenRotate()}
		} else if !proto.Equal(generations[0], request.GetGenRotate()) {
			return gkmFakeRefusal(http.StatusConflict, generations[0])
		}
		return nil
	})
}

func (self *gkmFakeApi) Forms(ctx context.Context, repoId sidecar.Id) (*protocol.GkmFormsReply, error) {
	reply := &protocol.GkmFormsReply{}
	err := self.call("Forms", func() error {
		reply.Forms = slices.Clone(self.store.repoForms[repoId])
		return nil
	})
	return reply, err
}

// Returns the newest form independently of the ordinary forms list.
func (self *gkmFakeApi) LatestMigrationForm(ctx context.Context, repoId sidecar.Id) (*bridge.Signed, error) {
	var latest *bridge.Signed
	err := self.call("LatestMigrationForm", func() error {
		forms := self.store.repoForms[repoId]
		if len(forms) == 0 {
			return gkmFakeRefusal(http.StatusNotFound, nil)
		}
		latest = forms[len(forms)-1]
		return nil
	})
	return latest, err
}

func (self *gkmFakeApi) Epochs(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, after uint64) (*protocol.GkmEpochsReply, error) {
	reply := &protocol.GkmEpochsReply{}
	err := self.call("Epochs", func() error {
		for epoch, object := range self.store.groupEpochs[groupId] {
			if after < uint64(epoch) && self.store.prunedBelowEpoch <= uint64(epoch) {
				reply.Epochs = append(reply.Epochs, &protocol.GkmEpochEntry{Epoch: uint64(epoch), Object: object})
			}
		}
		return nil
	})
	return reply, err
}

func (self *gkmFakeApi) CommitEpoch(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, epoch uint64, request *protocol.GkmEpochRequest) error {
	return self.call("CommitEpoch", func() error {
		store := self.store
		epochs := store.groupEpochs[groupId]
		switch {
		case uint64(len(epochs)) < epoch || epoch == 0:
			return gkmFakeRefusal(http.StatusForbidden, nil)
		case epoch < uint64(len(epochs)):
			if bytes.Equal(epochs[epoch].GetCommit(), request.GetCommit()) {
				return nil
			}
			return gkmFakeRefusal(http.StatusConflict, epochs[epoch])
		}
		// gkm's copy of the header, where the commit's clear framing shows one
		var header *protocol.GkmCommitHeader
		if parsed, err := sidecar.ParseMlsHeader(request.GetCommit()); err == nil {
			header = &protocol.GkmCommitHeader{}
			if err := proto.Unmarshal(parsed.AuthenticatedData, header); err != nil {
				header = nil
			}
		}
		store.groupEpochs[groupId] = append(epochs, &protocol.GkmEpochObject{
			Commit:              request.GetCommit(),
			Header:              header,
			Uploader:            self.sidecarId.Bytes(),
			TimeMs:              store.clock.Now().UnixMilli(),
			GenWrap:             request.GetGenWrap(),
			SealedGroupInfo:     request.GetSealedGroupInfo(),
			GroupInfoGeneration: request.GetGroupInfoGeneration(),
		})
		return nil
	})
}

func (self *gkmFakeApi) Generations(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, since uint64) (*protocol.GkmGenerationsReply, error) {
	reply := &protocol.GkmGenerationsReply{}
	err := self.call("Generations", func() error {
		generations := self.store.groupGenerations[groupId]
		if since < uint64(len(generations)) {
			reply.Generations = slices.Clone(generations[since:])
		}
		return nil
	})
	return reply, err
}

// Returns one bounded page of the carried ladder.
func (self *gkmFakeApi) MovedLadderPage(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, since uint64) (*protocol.GkmGenerationsReply, error) {
	reply := &protocol.GkmGenerationsReply{}
	err := self.call("MovedLadderPage", func() error {
		generations := self.store.groupGenerations[groupId]
		if since < uint64(len(generations)) {
			reply.Generations = []*bridge.Signed{generations[since]}
		}
		return nil
	})
	return reply, err
}

// Answers a pinned read's 503 while the store holds the repo in part.
func (self *gkmFakeApi) pinned(route string, read func() error) error {
	inPart := false
	err := self.call(route, func() error {
		inPart = self.store.inPart
		return nil
	})
	if err != nil {
		return err
	}
	if inPart {
		return gkmFakeRefusal(http.StatusServiceUnavailable, nil)
	}
	return read()
}

// A page of the ladder where the repo moved, at the pin.
func (self *gkmFakeApi) PinnedGenerations(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, since uint64) (*protocol.GkmGenerationsReply, error) {
	var reply *protocol.GkmGenerationsReply
	err := self.pinned("PinnedGenerations", func() (err error) {
		reply, err = self.MovedLadderPage(ctx, repoId, groupId, since)
		return err
	})
	return reply, err
}

// The epochs at the pin.
func (self *gkmFakeApi) PinnedEpochs(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, after uint64) (*protocol.GkmEpochsReply, error) {
	var reply *protocol.GkmEpochsReply
	err := self.pinned("PinnedEpochs", func() (err error) {
		reply, err = self.Epochs(ctx, repoId, groupId, after)
		return err
	})
	return reply, err
}

// The drop keys at the pin.
func (self *gkmFakeApi) PinnedDropKeys(ctx context.Context, repoId sidecar.Id, since uint64) (*protocol.GkmGenerationsReply, error) {
	var reply *protocol.GkmGenerationsReply
	err := self.pinned("PinnedDropKeys", func() (err error) {
		reply, err = self.DropKeysFrom(ctx, repoId, since)
		return err
	})
	return reply, err
}

func (self *gkmFakeApi) ClaimGeneration(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, generation uint64, rotate *bridge.Signed) error {
	return self.call("ClaimGeneration", func() error {
		store := self.store
		generations := store.groupGenerations[groupId]
		switch {
		case generation == 0 || uint64(len(generations))+1 < generation:
			return gkmFakeRefusal(http.StatusForbidden, nil)
		case generation <= uint64(len(generations)):
			held := generations[generation-1]
			if proto.Equal(held, rotate) {
				return nil
			}
			return gkmFakeRefusal(http.StatusPreconditionFailed, held)
		}
		store.groupGenerations[groupId] = append(generations, rotate)
		return nil
	})
}

// The recipient a stored delivery names, as a wrap path writes it.
func gkmFakeDeliveryBody(deliveryBytes []byte) (*protocol.KeyDelivery, sidecar.GkmWrapType, string, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(deliveryBytes, signed); err != nil {
		return nil, 0, "", err
	}
	if signed.GetType() == uint32(bridge.SignedType_SIGNED_DELEGATION_WRAP) {
		wrap := &protocol.DelegationWrap{}
		if err := proto.Unmarshal(signed.GetBody(), wrap); err != nil {
			return nil, 0, "", err
		}
		return wrap.GetWrap(), sidecar.GkmWrapTypeDelegation, "d:" + hex.EncodeToString(wrap.GetWrap().GetRecipient()), nil
	}
	wrap := &protocol.ReaderWrap{}
	if err := proto.Unmarshal(signed.GetBody(), wrap); err != nil {
		return nil, 0, "", err
	}
	return wrap.GetWrap(), sidecar.GkmWrapTypeReader, "s:" + hex.EncodeToString(wrap.GetWrap().GetRecipient()), nil
}

func (self *gkmFakeApi) Wraps(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, generation uint64, query *sidecar.GkmWrapsQuery) (*protocol.GkmWrapsReply, error) {
	reply := &protocol.GkmWrapsReply{}
	err := self.call("Wraps", func() error {
		store := self.store
		if query != nil && query.Want != nil {
			store.lateAsks = append(store.lateAsks, fmt.Sprintf("%s:%d", query.Recipient, generation))
		}
		paths := []string{}
		for path := range store.pathWraps {
			paths = append(paths, path)
		}
		slices.Sort(paths)
		for _, path := range paths {
			body, _, recipient, err := gkmFakeDeliveryBody(store.pathWraps[path])
			if err != nil || !bytes.Equal(body.GetGroupId(), groupId.Bytes()) || body.GetGeneration() != generation {
				continue
			}
			if query != nil && query.Recipient != "" && query.Recipient != recipient {
				continue
			}
			signed := &bridge.Signed{}
			if err := proto.Unmarshal(store.pathWraps[path], signed); err == nil {
				reply.Wraps = append(reply.Wraps, signed)
			}
		}
		return nil
	})
	return reply, err
}

func (self *gkmFakeApi) UploadWraps(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, generation uint64, commitment []byte, batch *protocol.GkmWrapBatch) (*protocol.GkmWrapBatchReply, error) {
	reply := &protocol.GkmWrapBatchReply{}
	err := self.call("UploadWraps", func() error {
		store := self.store
		if status, ok := store.itemRefusals[self.label+":UploadWraps"]; ok {
			delete(store.itemRefusals, self.label+":UploadWraps")
			for range batch.GetDeliveries() {
				reply.Results = append(reply.Results, &protocol.GkmWrapResult{Status: uint32(status)})
			}
			return nil
		}
		for _, deliveryBytes := range batch.GetDeliveries() {
			body, wrapType, _, err := gkmFakeDeliveryBody(deliveryBytes)
			if err != nil {
				reply.Results = append(reply.Results, &protocol.GkmWrapResult{Status: http.StatusBadRequest})
				continue
			}
			path, err := sidecar.GkmWrapPath(groupId, generation, commitment, wrapType, body.GetRecipient(), body.GetRecipientKeySha256())
			if err != nil || body.GetGeneration() != generation || !bytes.Equal(body.GetCommitment(), commitment) {
				reply.Results = append(reply.Results, &protocol.GkmWrapResult{Status: http.StatusBadRequest})
				continue
			}
			if body.GetDeliveryKind() == uint32(sidecar.GkmDeliveryLate) && generation != uint64(len(store.groupGenerations[groupId])) {
				// a late delivery only of the newest generation
				reply.Results = append(reply.Results, &protocol.GkmWrapResult{Status: http.StatusConflict})
				continue
			}
			if held, ok := store.pathWraps[path]; ok {
				if bytes.Equal(held, deliveryBytes) {
					reply.Results = append(reply.Results, &protocol.GkmWrapResult{Status: http.StatusCreated})
				} else {
					reply.Results = append(reply.Results, &protocol.GkmWrapResult{Status: http.StatusPreconditionFailed, Winner: held})
				}
				continue
			}
			store.pathWraps[path] = bytes.Clone(deliveryBytes)
			reply.Results = append(reply.Results, &protocol.GkmWrapResult{Status: http.StatusCreated})
		}
		return nil
	})
	return reply, err
}

func (self *gkmFakeApi) UploadRecoveryWraps(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, generation uint64, commitment []byte, batch *protocol.GkmRecoveryWrapBatch) (*protocol.GkmWrapBatchReply, error) {
	reply := &protocol.GkmWrapBatchReply{}
	err := self.call("UploadRecoveryWraps", func() error {
		store := self.store
		for _, item := range batch.GetItems() {
			path := fmt.Sprintf("gkm/recovery/%s/%s/%020d/%s/%s", hex.EncodeToString(item.GetMemberId()), hex.EncodeToString(groupId.Bytes()),
				generation, hex.EncodeToString(commitment[:8]), hex.EncodeToString(item.GetBindingPrefix()))
			if held, ok := store.pathRecoveryWraps[path]; ok && !bytes.Equal(held, item.GetCiphertext()) {
				reply.Results = append(reply.Results, &protocol.GkmWrapResult{Status: http.StatusPreconditionFailed, Winner: held})
				continue
			}
			store.pathRecoveryWraps[path] = bytes.Clone(item.GetCiphertext())
			reply.Results = append(reply.Results, &protocol.GkmWrapResult{Status: http.StatusCreated})
		}
		return nil
	})
	return reply, err
}

// Stores moved recovery ciphertext at the destination group's canonical path.
func (self *gkmFakeApi) UploadMovedRecoveryWraps(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, migrationId sidecar.Id, generation uint64, commitment []byte, batch *protocol.GkmRecoveryWrapBatch) (*protocol.GkmWrapBatchReply, error) {
	if err := self.call("UploadMovedRecoveryWraps", func() error {
		forms := self.store.repoForms[repoId]
		if len(forms) == 0 {
			return gkmFakeRefusal(http.StatusForbidden, nil)
		}
		signed := forms[len(forms)-1]
		form := &protocol.GroupForm{}
		if err := proto.Unmarshal(signed.GetBody(), form); err != nil {
			return err
		}
		move, err := sidecar.ParseGkmMovedLadder(form)
		if err != nil || move == nil || move.MigrationId != migrationId || !bytes.Equal(form.GetGroupId(), groupId.Bytes()) ||
			!bytes.Equal(signed.GetSignerId(), self.sidecarId.Bytes()) || form.GetGeneration() != generation {
			return gkmFakeRefusal(http.StatusForbidden, nil)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return self.UploadRecoveryWraps(ctx, repoId, groupId, generation, commitment, batch)
}

func (self *gkmFakeApi) ReaderKey(ctx context.Context, sidecarId sidecar.Id) (*bridge.Signed, error) {
	var readerKey *bridge.Signed
	err := self.call("ReaderKey", func() error {
		held, ok := self.store.readerKeys[sidecarId]
		if !ok {
			return gkmFakeRefusal(http.StatusNotFound, nil)
		}
		readerKey = held
		return nil
	})
	return readerKey, err
}

func (self *gkmFakeApi) ReaderKeys(ctx context.Context, sidecarIds []sidecar.Id) ([]*bridge.Signed, error) {
	readerKeys := []*bridge.Signed{}
	err := self.call("ReaderKeys", func() error {
		for _, sidecarId := range sidecarIds {
			if held, ok := self.store.readerKeys[sidecarId]; ok {
				readerKeys = append(readerKeys, held)
			} else {
				readerKeys = append(readerKeys, &bridge.Signed{})
			}
		}
		return nil
	})
	return readerKeys, err
}

// The object a test planted for the Delegation, or nil for none, as GkmApi answers a 404.
func (self *gkmFakeApi) DelegationKey(ctx context.Context, configRepoId sidecar.Id, delegationId []byte) ([]byte, error) {
	var key []byte
	err := self.call("DelegationKey", func() error {
		key = bytes.Clone(self.store.delegationKeys[string(delegationId)])
		return nil
	})
	return key, err
}

// The objects a test planted for the Delegations, in order, nil for none, one call per 256 as GkmApi makes them.
func (self *gkmFakeApi) DelegationKeys(ctx context.Context, configRepoId sidecar.Id, delegationIds [][]byte) ([][]byte, error) {
	keys := [][]byte{}
	for start := 0; start < len(delegationIds); start += 256 {
		err := self.call("DelegationKeys", func() error {
			for _, delegationId := range delegationIds[start:min(len(delegationIds), start+256)] {
				keys = append(keys, bytes.Clone(self.store.delegationKeys[string(delegationId)]))
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return keys, nil
}

func (self *gkmFakeApi) ClaimKeyPackage(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, target sidecar.Id) (*protocol.GkmKeyPackageClaimReply, error) {
	reply := &protocol.GkmKeyPackageClaimReply{}
	err := self.call("ClaimKeyPackage", func() error {
		store := self.store
		keyPackages := store.keyPackages[target]
		// a one-time KeyPackage first, then the last-resort one, which is never deleted
		index := slices.IndexFunc(keyPackages, func(keyPackage *sidecar.MlsKeyPackage) bool { return !keyPackage.LastResort })
		if index < 0 {
			index = slices.IndexFunc(keyPackages, func(keyPackage *sidecar.MlsKeyPackage) bool { return keyPackage.LastResort })
		}
		if index < 0 {
			return gkmFakeRefusal(http.StatusNotFound, nil)
		}
		keyPackage := keyPackages[index]
		reply.KeyPackageRef = keyPackage.Ref
		reply.KeyPackage = keyPackage.Encoded
		if !keyPackage.LastResort {
			store.keyPackages[target] = slices.Delete(slices.Clone(keyPackages), index, index+1)
		}
		return nil
	})
	return reply, err
}

func (self *gkmFakeApi) UploadWelcome(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, epoch uint64, request *protocol.GkmWelcomeRequest) error {
	return self.call("UploadWelcome", func() error {
		store := self.store
		epochs := store.groupEpochs[groupId]
		if uint64(len(epochs)) <= epoch {
			return gkmFakeRefusal(http.StatusNotFound, nil)
		}
		if !bytes.Equal(epochs[epoch].GetUploader(), self.sidecarId.Bytes()) {
			return gkmFakeRefusal(http.StatusForbidden, nil)
		}
		key := fmt.Sprintf("%s/%d", hex.EncodeToString(groupId.Bytes()), epoch)
		if held, ok := store.groupWelcomes[key]; ok && !bytes.Equal(held, request.GetWelcome()) {
			return gkmFakeRefusal(http.StatusConflict, nil)
		}
		store.groupWelcomes[key] = bytes.Clone(request.GetWelcome())
		for _, recipient := range request.GetRecipients() {
			recipientId := sidecar.Id(recipient.GetSidecarId())
			pointer := &protocol.GkmWelcomePointer{GroupId: groupId.Bytes(), Epoch: epoch, KeyPackageRef: recipient.GetKeyPackageRef()}
			// one pointer per (recipient, group, epoch), whatever KeyPackage the Add used
			if slices.ContainsFunc(store.welcomeEntries[recipientId], func(entry *protocol.GkmWelcomeEntry) bool {
				return bytes.Equal(entry.GetPointer().GetGroupId(), groupId.Bytes()) && entry.GetPointer().GetEpoch() == epoch
			}) {
				continue
			}
			store.welcomeEntries[recipientId] = append(store.welcomeEntries[recipientId], &protocol.GkmWelcomeEntry{
				KeyPackageRef: recipient.GetKeyPackageRef(), Pointer: pointer, Welcome: bytes.Clone(request.GetWelcome()),
			})
		}
		return nil
	})
}

func (self *gkmFakeApi) WelcomeStands(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, epoch uint64) (bool, error) {
	stands := false
	err := self.call("WelcomeStands", func() error {
		_, stands = self.store.groupWelcomes[fmt.Sprintf("%s/%d", hex.EncodeToString(groupId.Bytes()), epoch)]
		return nil
	})
	return stands && err == nil, err
}

func (self *gkmFakeApi) Welcomes(ctx context.Context) ([]*protocol.GkmWelcomeEntry, error) {
	entries := []*protocol.GkmWelcomeEntry{}
	err := self.call("Welcomes", func() error {
		entries = slices.Clone(self.store.welcomeEntries[self.sidecarId])
		return nil
	})
	return entries, err
}

func (self *gkmFakeApi) GroupInfo(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, want *uint64) (*protocol.GkmGroupInfoObject, error) {
	var object *protocol.GkmGroupInfoObject
	err := self.call("GroupInfo", func() error {
		if want != nil {
			self.store.groupInfoWants = append(self.store.groupInfoWants, *want)
		}
		held, ok := self.store.groupInfos[groupId]
		if !ok {
			return gkmFakeRefusal(http.StatusNotFound, nil)
		}
		object = held
		return nil
	})
	return object, err
}

func (self *gkmFakeApi) UploadGroupInfo(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, object *protocol.GkmGroupInfoObject) error {
	return self.call("UploadGroupInfo", func() error {
		// it rises at each write
		if held, ok := self.store.groupInfos[groupId]; ok && object.GetEpoch() <= held.GetEpoch() {
			return gkmFakeRefusal(http.StatusConflict, held)
		}
		self.store.groupInfos[groupId] = object
		return nil
	})
}

// The most GenRotates one drop-key answer carries (§10.14).
const gkmFakeDropKeyMaxCount = 64

func (self *gkmFakeApi) DropKeys(ctx context.Context, repoId sidecar.Id, since uint64) (*protocol.GkmGenerationsReply, error) {
	return self.dropKeys("DropKeys", repoId, since, false)
}

// The keys of since and every later generation dropped.
func (self *gkmFakeApi) DropKeysFrom(ctx context.Context, repoId sidecar.Id, since uint64) (*protocol.GkmGenerationsReply, error) {
	return self.dropKeys("DropKeysFrom", repoId, since, true)
}

// The newest page of the GenRotates after since, or their first.
func (self *gkmFakeApi) dropKeys(route string, repoId sidecar.Id, since uint64, first bool) (*protocol.GkmGenerationsReply, error) {
	reply := &protocol.GkmGenerationsReply{}
	err := self.call(route, func() error {
		store := self.store
		forms := store.repoForms[repoId]
		if len(forms) == 0 {
			return gkmFakeRefusal(http.StatusNotFound, nil)
		}
		form := &protocol.GroupForm{}
		if err := proto.Unmarshal(forms[len(forms)-1].GetBody(), form); err != nil {
			return gkmFakeRefusal(http.StatusNotFound, nil)
		}
		generations := store.groupGenerations[sidecar.Id(form.GetGroupId())]
		if since < uint64(len(generations)) {
			after := generations[since:]
			if gkmFakeDropKeyMaxCount < len(after) {
				if first {
					after = after[:gkmFakeDropKeyMaxCount]
				} else {
					after = after[len(after)-gkmFakeDropKeyMaxCount:]
				}
			}
			reply.Generations = slices.Clone(after)
		}
		return nil
	})
	return reply, err
}

// Publishes KeyPackages of a device at gkm, as its upkeep would: count one-time ones, and its last-resort one when
// asked.
func (self *gkmFakeStore) publishKeyPackages(device *gkmWorldDevice, count int, lastResort bool) {
	self.t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for index := 0; index < count; index += 1 {
		keyPackage, err := device.mls.CreateKeyPackage(false)
		if err != nil {
			self.t.Fatal(err)
		}
		self.keyPackages[device.id] = append(self.keyPackages[device.id], keyPackage)
	}
	if lastResort {
		keyPackage, err := device.mls.CreateKeyPackage(true)
		if err != nil {
			self.t.Fatal(err)
		}
		self.keyPackages[device.id] = append(self.keyPackages[device.id], keyPackage)
	}
}

// The Welcome pointers gkm holds for a device, as epochs in order.
func (self *gkmFakeStore) welcomeEpochs(device *gkmWorldDevice) []uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	epochs := []uint64{}
	for _, entry := range self.welcomeEntries[device.id] {
		epochs = append(epochs, entry.GetPointer().GetEpoch())
	}
	return epochs
}
