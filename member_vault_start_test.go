//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A person opens ur.io and starts an agent right after they were let in (HOME-1), while this device makes their first
// vault: its RepoCreate is in the network's log, and this device hasn't read it back yet. The start waits for the vault
// that is being made. Made beside it, the same RepoCreate went out twice, the log refused one of the two, and whichever
// asked for that one failed.
func TestASessionStartsWhileItsMembersVaultIsMade(t *testing.T) {
	host := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			return
		}
		body, err := proto.Marshal(&protocol.EvsRepoObject{State: protocol.EvsRepoState_EVS_REPO_ACTIVE})
		if err != nil {
			t.Error(err)
		}
		writer.Write(body)
	})
	world := newTestMemberVaultFiler(t, newEvsTestClient(t, host, newEvsTestStore(t)).client)
	world.evs.args.Config = func() GkmAuthView { return world.client.State() }
	// a person who stops waiting, so that what the start does here is over before the vault's making goes on
	stopped, stop := context.WithCancel(t.Context())
	stop()
	filed, started := 0, error(nil)
	world.evs.args.FileStatement = func(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
		create, ok := proto.Clone(body).(*protocol.RepoCreate)
		if !ok {
			t.Errorf("the device filed %s", signedType)
			return errors.New("not a RepoCreate")
		}
		filed += 1
		create.Header = world.net.header()
		verdict := world.net.post(world.laptop, signedType, create)
		world.publish()
		if verdict.Refusal != nil {
			return verdict.Refusal
		}
		started = world.running.makeSessionVault(stopped)
		return world.client.CatchUp(ctx)
	}
	made := world.record.writer.vaultFiler(t.Context())
	if made != nil || filed != 1 || !errors.Is(started, context.Canceled) {
		t.Fatalf("the vault was filed %d times: its making ended with %v, and a start beside it with %v", filed, made, started)
	}
}

// Whoever waits for a vault that is being made goes when they stop waiting, and files nothing.
func TestRecordVaultInTheMakingIsLeftByWhoStopsWaiting(t *testing.T) {
	world := newTestRecordVaultKept(t)
	stopped, stop := context.WithCancel(t.Context())
	stop()
	file, waited := world.member.evs.args.FileStatement, error(nil)
	world.member.evs.args.FileStatement = func(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
		_, waited = world.member.vault.Ensure(stopped)
		return file(ctx, signedType, body)
	}
	vaultId, err := world.member.vault.Ensure(t.Context())
	if err != nil || vaultId == (Id{}) || len(world.filed) != 1 || !errors.Is(waited, context.Canceled) {
		t.Fatalf("the vault %s: %v, after %v was filed and one who stopped waiting got %v", vaultId, err, world.filed, waited)
	}
}

// A store that has a repo's creation and doesn't take it as active yet: it refuses everything until active is called, and
// tells each refusal.
type testKeyingStore struct {
	inner   http.Handler
	refused chan struct{}

	stateLock sync.Mutex
	isActive  bool
}

func newTestKeyingStore(inner http.Handler) *testKeyingStore {
	return &testKeyingStore{inner: inner, refused: make(chan struct{}, 64)}
}

// Takes the repo as active.
func (self *testKeyingStore) activate() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isActive = true
}

// The inner store's answer once the repo is active, and 409 REPO_KEYING before.
func (self *testKeyingStore) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	self.stateLock.Lock()
	isActive := self.isActive
	self.stateLock.Unlock()
	if isActive {
		self.inner.ServeHTTP(writer, request)
		return
	}
	body, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING})
	writer.WriteHeader(http.StatusConflict)
	writer.Write(body)
	select {
	case self.refused <- struct{}{}:
	default:
	}
}

// A session that starts while its member's vault is named in the log and the store hasn't taken it as active yet has the
// making of it waited for, and then takes its claim there.
func TestASessionClaimsInAVaultThatIsBeingFinished(t *testing.T) {
	for _, start := range []struct {
		name    string
		acquire func(claims *harnessSessionClaims, ctx context.Context, runId Id) (*harnessSessionLease, error)
	}{
		{name: "a session whose claim must be proved, as a page's", acquire: (*harnessSessionClaims).acquire},
		{name: "the person's own on a device", acquire: (*harnessSessionClaims).acquireOwn},
	} {
		t.Run(start.name, func(t *testing.T) {
			runId := NewId()
			writer, claims, _ := testSessionClaimPair(t, runId)
			store := newTestKeyingStore(writer.server)
			writer.test.client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: store})
			unfinished := errors.New("the vault's making ended")
			claims.makeVault = func(ctx context.Context) error { return unfinished }
			if lease, err := start.acquire(claims, t.Context(), runId); lease != nil || !errors.Is(err, ErrSessionClaimUnavailable) || !errors.Is(err, unfinished) {
				t.Errorf("a start in a vault that nobody finishes claimed %v: %v", lease, err)
			}
			asked := 0
			claims.makeVault = func(ctx context.Context) error {
				asked += 1
				store.activate()
				return nil
			}
			lease, err := start.acquire(claims, t.Context(), runId)
			if err != nil || lease == nil || asked != 1 {
				t.Fatalf("a start in a vault being finished claimed %v after asking for it %d times: %v", lease, asked, err)
			}
			lease.release()
		})
	}
}

// A run that starts while its member's vault is being made reads their instructions once the store has the vault as
// active, as its keeper learns that. Past the bound it is told so, which a page answers unavailable, to be asked again,
// and not failed.
func TestHarnessStandingInstructionsWaitForTheVaultToBeFinished(t *testing.T) {
	registerTestConfigAclCompiler(t)
	const original = "Standing instructions of a vault made a moment ago."
	world := newTestMemberConfigCore(t, `{"version":1,"instructions":"`+original+`"}`, evsTestStillClock{})
	evs := world.core.EvsClient()
	store := newTestKeyingStore(world.vault)
	evs.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: store})
	record, err := world.core.Record()
	if err != nil {
		t.Fatal(err)
	}
	keeper, err := newRecordVaultMember(record, world.core.memberReplica.(*MemberReplica).follower.client, evs, nil, func(ctx context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	harness := &Harness{network: &harnessSidecarNetwork{sidecar: world.core}}

	evs.settings = DefaultEvsSettings()
	evs.settings.FirstKeyTimeout = time.Millisecond
	evs.clock = newEvsTestClock()
	if _, err := harness.standingInstructions(t.Context()); !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING) ||
		harnessPageCode(err) != harnessPageCodeUnavailable {
		t.Errorf("a run's start past its bound, which a page answers %q: %v", harnessPageCode(err), err)
	}

	evs.settings = DefaultEvsSettings()
	evs.clock = evsTestStillClock{}
	for len(store.refused) != 0 {
		<-store.refused
	}
	type started struct {
		text string
		err  error
	}
	ended := make(chan started, 1)
	go func() {
		text, err := harness.standingInstructions(t.Context())
		ended <- started{text: text, err: err}
	}()
	select {
	case <-store.refused:
	case run := <-ended:
		t.Fatalf("the run's start ended before it asked the store: %q, %v", run.text, run.err)
	}
	store.activate()
	if err := keeper.finished.keep(world.vault.repoId); err != nil {
		t.Fatal(err)
	}
	if run := <-ended; run.err != nil || run.text != original {
		t.Errorf("the run's start once the vault was finished: %q, %v", run.text, run.err)
	}
}
