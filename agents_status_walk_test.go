//go:build !ios_extension && !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// What a device's status writes ask of evs as its agents grow in number, and which pushes may raise the read record of
// a status file it wrote (agents_cards_kept.go's statuses row).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A transport that counts what evs answers, and may change the pages of its log.
type testAgentStatusTransport struct {
	transport http.RoundTripper

	stateLock sync.Mutex
	cost      testAgentStatusCost
	answerLog func(reply *protocol.EvsLogReply)
}

// What evs answered: requests, the pages of its log among them, statements, the bytes of directories' lists, which name
// each file in them, and all other bytes.
type testAgentStatusCost struct {
	requests      int
	logPages      int
	statements    int
	listByteCount int
	byteCount     int
}

// Sends request, its answer counted.
func (self *testAgentStatusTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := self.transport.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.cost.requests += 1
	listByteCount := 0
	switch {
	case response.StatusCode != http.StatusOK:
	case strings.HasSuffix(request.URL.Path, "/read"):
		frames := NewEvsReadFrames(bytes.NewReader(body))
		for {
			frame, err := frames.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			if frame.GetStatement() != nil {
				self.cost.statements += 1
			}
			listByteCount += proto.Size(frame.GetPath().GetNames())
			for _, delta := range frame.GetPath().GetDeltas() {
				listByteCount += proto.Size(delta)
			}
		}
	case strings.HasSuffix(request.URL.Path, "/log"):
		reply := &protocol.EvsLogReply{}
		if err := proto.Unmarshal(body, reply); err != nil {
			return nil, err
		}
		if self.answerLog != nil {
			self.answerLog(reply)
			if body, err = proto.Marshal(reply); err != nil {
				return nil, err
			}
		}
		self.cost.logPages += 1
		self.cost.statements += len(reply.GetStatements())
	}
	self.cost.listByteCount += listByteCount
	self.cost.byteCount += len(body) - listByteCount
	response.Body = io.NopCloser(bytes.NewReader(body))
	return response, nil
}

// What was answered since the last call.
func (self *testAgentStatusTransport) take() testAgentStatusCost {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	cost := self.cost
	self.cost = testAgentStatusCost{}
	return cost
}

// Has change see each page of the log before the device does, nil for none.
func (self *testAgentStatusTransport) changeLog(change func(reply *protocol.EvsLogReply)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.answerLog = change
}

// One device's agents, their cards and their statuses on a real evs repo of a network that admits format 2.
type testAgentStatusWalkEnv struct {
	writer    *evsTestWriter
	client    *AgentsClient
	transport *testAgentStatusTransport
	names     []AgentName
	written   int
}

// That repo, with agentCount agents' cards in it.
func newTestAgentStatusWalkEnv(t *testing.T, agentCount int) *testAgentStatusWalkEnv {
	t.Helper()
	writer, world := newEvsTestWriter(t), newTestAgentCardsWorld(t)
	writer.admitFormat2()
	deviceId, memberId, repoId := writer.world.signer.sidecarId, testConfigId("walk member"), writer.world.repoId
	world.members[deviceId], world.agentsRepos[memberId] = memberId, repoId
	env := &testAgentStatusWalkEnv{writer: writer, client: world.client(deviceId)}
	env.client.args.Repo = func(Id) AgentsRepoAccess { return writer.repo }
	for n := range agentCount {
		name := AgentName(fmt.Sprintf("helper-%d", n))
		data, err := EncodeAgentCard(&AgentCard{Name: name, AgentId: testConfigId(string(name)), SidecarId: deviceId, Host: "laptop",
			Model: "local-gemma", Harness: "ur 1.0", Started: world.now()}, env.client.settings)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.write(t, AgentCardPath(name), data); err != nil {
			t.Fatal(err)
		}
		writer.server.know(agentStatusPath(name))
		env.names = append(env.names, name)
	}
	env.transport = &testAgentStatusTransport{transport: &evsTestTransport{handler: writer.server}}
	writer.test.client.http.transport = wrapSidecarApiTransport(env.transport)
	return env
}

// Writes a status of name that no other one says.
func (self *testAgentStatusWalkEnv) write(name AgentName) error {
	self.written += 1
	return self.client.WriteStatus(context.Background(), &AgentStatusWrite{Name: name, Status: &AgentStatus{
		State: AgentStateWorking, Activity: fmt.Sprintf("step %d", self.written), Updated: self.client.clock.Now(),
	}})
}

// The read record of name's status file, nil for none.
func (self *testAgentStatusWalkEnv) record(t *testing.T, name AgentName) *EvsReadRecord {
	t.Helper()
	record, ok, err := self.writer.repo.client.pins.ReadRecord(self.writer.world.repoId, self.writer.world.refId, agentStatusPath(name))
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		return nil
	}
	return record
}

// The most that evs answers one status write of a device with agentCount agents, once each has written one. evs serves
// statements two at a time beside a read here, so a longer walk pages the log.
func testAgentStatusWriteCost(t *testing.T, agentCount int) testAgentStatusCost {
	t.Helper()
	const roundCount = 3
	env := newTestAgentStatusWalkEnv(t, agentCount)
	env.writer.world.window = 2
	sum, most := testAgentStatusCost{}, testAgentStatusCost{}
	for round := range roundCount {
		for _, name := range env.names {
			env.transport.take()
			if err := env.write(name); err != nil {
				t.Fatalf("round %d: %s: %v", round, name, err)
			}
			if round == 0 {
				// a first status reads its agent's card
				continue
			}
			cost := env.transport.take()
			sum.requests, sum.logPages = sum.requests+cost.requests, sum.logPages+cost.logPages
			sum.statements, sum.byteCount = sum.statements+cost.statements, sum.byteCount+cost.byteCount
			sum.listByteCount, most.listByteCount = sum.listByteCount+cost.listByteCount, max(most.listByteCount, cost.listByteCount)
			most.requests, most.logPages = max(most.requests, cost.requests), max(most.logPages, cost.logPages)
			most.statements, most.byteCount = max(most.statements, cost.statements), max(most.byteCount, cost.byteCount)
		}
	}
	writeCount := float64((roundCount - 1) * agentCount)
	t.Logf("%d agents, each write: %.1f requests, %.1f log pages, %.1f statements, %.0f bytes and %.0f of directories' lists; at most %+v", agentCount,
		float64(sum.requests)/writeCount, float64(sum.logPages)/writeCount, float64(sum.statements)/writeCount,
		float64(sum.byteCount)/writeCount, float64(sum.listByteCount)/writeCount, most)
	return most
}

// DUE-18. A status write is answered the pushes since the one before it and not those since its own agent's last, so it
// costs a device of many agents what it costs one of a few.
func TestAgentStatusWriteCostsTheSameHoweverManyAgents(t *testing.T) {
	few, many := testAgentStatusWriteCost(t, 4), testAgentStatusWriteCost(t, 40)
	if few.statements == 0 || few.logPages == 0 {
		t.Fatalf("no write of a few agents was answered a statement and a page of the log: %+v", few)
	}
	if few.statements < many.statements || few.logPages < many.logPages || few.requests < many.requests {
		t.Errorf("a write of 40 agents was answered up to %+v, one of 4 up to %+v", many, few)
	}
	// the list of the statuses' directory names every agent's file; all else differs with the lengths of its numbers alone
	if few.byteCount+few.byteCount/10 < many.byteCount {
		t.Errorf("a write of 40 agents was answered up to %d bytes, one of 4 up to %d", many.byteCount, few.byteCount)
	}
}

// The read record of a status file rises with the next write of its agent, to the head that the write's pass verified,
// over pushes that this device checked whole and that left the file alone. Over any other stretch it stays where the
// file was read, and the write checks every push since.
func TestAgentStatusRecordRisesOnlyOverCheckedPushesOfOtherFiles(t *testing.T) {
	const name = AgentName("helper-0")
	path := agentStatusPath(name)
	for _, test := range []struct {
		what   string
		raised bool
		// the holder lied or could not show the pushes, so the pass may fail
		refused bool
		between func(t *testing.T, env *testAgentStatusWalkEnv, other *evsTestWriter)
	}{
		{what: "pushes of other files", raised: true, between: func(t *testing.T, env *testAgentStatusWalkEnv, other *evsTestWriter) {}},
		{what: "a push that wrote the file", between: func(t *testing.T, env *testAgentStatusWalkEnv, other *evsTestWriter) {
			if _, err := other.write(t, path, []byte(`{"state":"idle","updated":"2026-12-01T10:00:00Z"}`)); err != nil {
				t.Fatal(err)
			}
		}},
		{what: "a push that removed the file", between: func(t *testing.T, env *testAgentStatusWalkEnv, other *evsTestWriter) {
			if _, err := other.write(t, path, nil); err != nil {
				t.Fatal(err)
			}
		}},
		{what: "a push whose list says no more than the file's directory", between: func(t *testing.T, env *testAgentStatusWalkEnv, other *evsTestWriter) {
			directory := &evsTestChange{path: agentStatusDirectory}
			changes := []*evsTestChange{directory}
			for n := range 40 {
				child := fmt.Sprintf("other-%d.json", n)
				directory.children = append(directory.children, child)
				changes = append(changes, &evsTestChange{path: agentStatusDirectory + "/" + child, content: []byte("{}")})
			}
			version := env.writer.world.push(changes...)
			prefixes := env.writer.world.commits[version-1].parsed.ChangedPrefixes
			if len(prefixes) != 1 || !prefixes[0].Equal(env.writer.world.tokens(agentStatusDirectory)) {
				t.Fatalf("the push names %d prefixes, want the directory alone", len(prefixes))
			}
		}},
		{what: "a push that moved the ref to another path epoch", between: func(t *testing.T, env *testAgentStatusWalkEnv, other *evsTestWriter) {
			env.writer.world.pushPathEpoch(2)
		}},
		{what: "a log that leaves out the last push", refused: true, between: func(t *testing.T, env *testAgentStatusWalkEnv, other *evsTestWriter) {
			env.transport.changeLog(func(reply *protocol.EvsLogReply) {
				reply.Statements = reply.Statements[:max(0, len(reply.Statements)-1)]
			})
		}},
		{what: "a log that leaves out a push between", refused: true, between: func(t *testing.T, env *testAgentStatusWalkEnv, other *evsTestWriter) {
			env.transport.changeLog(func(reply *protocol.EvsLogReply) {
				if 2 < len(reply.Statements) {
					reply.Statements = append(reply.Statements[:1:1], reply.Statements[2:]...)
				}
			})
		}},
		{what: "a log with a push no writer signed", refused: true, between: func(t *testing.T, env *testAgentStatusWalkEnv, other *evsTestWriter) {
			env.transport.changeLog(func(reply *protocol.EvsLogReply) {
				reply.Statements[0].Statement = bytes.Clone(reply.Statements[0].Statement)
				reply.Statements[0].Statement[len(reply.Statements[0].Statement)-1] ^= 1
			})
		}},
		{what: "a log past the catch-up budget", refused: true, between: func(t *testing.T, env *testAgentStatusWalkEnv, other *evsTestWriter) {
			env.writer.test.client.settings.CatchUpByteCount = 1
		}},
		{what: "a head on another history", refused: true, between: func(t *testing.T, env *testAgentStatusWalkEnv, other *evsTestWriter) {
			world := env.writer.world
			world.stateLock.Lock()
			// the statuses' three pushes and the two after them, the first of which this device pinned
			world.commits = world.commits[:len(world.commits)-5]
			world.stateLock.Unlock()
			world.pushLabel = "forked"
			for n := range 6 {
				world.push(&evsTestChange{path: fmt.Sprintf("forked-%d", n), content: []byte("other")})
			}
		}},
	} {
		env := newTestAgentStatusWalkEnv(t, 3)
		other := env.writer.otherDevice(t, "other client")
		other.admitFormat2()
		for _, agent := range env.names {
			if err := env.write(agent); err != nil {
				t.Fatalf("%s: %v", test.what, err)
			}
		}
		before := env.record(t, name)
		if before == nil || before.PinVersion < before.CommitVersion {
			t.Fatalf("%s: the pass after the file's write did not read it: %+v", test.what, before)
		}
		if _, err := other.write(t, "notes/one", []byte("one")); err != nil {
			t.Fatal(err)
		}
		if _, err := other.write(t, "notes/two", []byte("two")); err != nil {
			t.Fatal(err)
		}
		test.between(t, env, other)
		place, err := env.client.placeWithRepo()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := env.client.statusCard(context.Background(), place, name); err != nil && !test.refused {
			t.Fatalf("%s: the pass: %v", test.what, err)
		}
		pin, _, err := env.writer.test.client.pins.Pin(env.writer.world.repoId, env.writer.world.refId)
		if err != nil {
			t.Fatal(err)
		}
		if !test.refused && pin.Version <= before.PinVersion {
			t.Fatalf("%s: the pass verified no push past %d", test.what, before.PinVersion)
		}
		after, want := env.record(t, name), *before
		if test.raised {
			want.PinVersion, want.PinChain = pin.Version, &pin.Chain
		}
		if after == nil || after.PinVersion != want.PinVersion || *after.PinChain != *want.PinChain ||
			after.EntryVersion != want.EntryVersion || after.CommitVersion != want.CommitVersion {
			t.Errorf("%s: the record stands at %+v, want %+v", test.what, after, &want)
		}
		if test.refused || strings.Contains(test.what, "path epoch") {
			// a holder that lied, or a ref whose files this world does not carry over
			continue
		}
		// what the holder did show holds the write up no more than before
		if err := env.write(name); err != nil {
			t.Errorf("%s: the next write: %v", test.what, err)
		}
	}
}

// A record raised over other agents' pushes still holds the file to the version this device wrote: an older one that
// evs serves in its place is refused and alarmed, and nothing is written over it.
func TestAgentStatusRecordRaisedStillRefusesAnOlderVersion(t *testing.T) {
	env := newTestAgentStatusWalkEnv(t, 3)
	name := env.names[0]
	for range 2 {
		for _, agent := range env.names {
			if err := env.write(agent); err != nil {
				t.Fatal(err)
			}
		}
	}
	place, err := env.client.placeWithRepo()
	if err != nil {
		t.Fatal(err)
	}
	before := env.record(t, name)
	if _, err := env.client.statusCard(context.Background(), place, name); err != nil {
		t.Fatal(err)
	}
	raised := env.record(t, name)
	if raised.PinVersion <= before.PinVersion || raised.EntryVersion < 2 {
		t.Fatalf("the record was not raised: %+v, before %+v", raised, before)
	}
	world := env.writer.world
	world.stateLock.Lock()
	commitCount := len(world.commits)
	world.serveVersion = map[string]uint64{agentStatusPath(name): raised.EntryVersion - 1}
	world.stateLock.Unlock()
	alarmCount := len(env.writer.test.eventsOf(SidecarEventEvsAlarm))
	if err := env.write(name); !errors.Is(err, ErrEvsEntryRefused) {
		t.Errorf("a write over a version older than the last: %v", err)
	}
	if len(env.writer.test.eventsOf(SidecarEventEvsAlarm)) == alarmCount {
		t.Error("the older version raised no alarm")
	}
	if len(world.commits) != commitCount {
		t.Error("a status was written over the older version")
	}
}

// A status whose push evs refused, as a holder does that takes no more writes, is not one this device wrote: the next
// pass does not read its file, and its record stays where the write's own read left it.
func TestAgentStatusRefusedIsNotReadAsWritten(t *testing.T) {
	env := newTestAgentStatusWalkEnv(t, 2)
	for _, agent := range env.names {
		if err := env.write(agent); err != nil {
			t.Fatal(err)
		}
	}
	server, name := env.writer.server, env.names[0]
	server.stateLock.Lock()
	for range 4 {
		server.pushRefusals = append(server.pushRefusals, &evsTestRefusal{status: http.StatusForbidden,
			reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE}})
	}
	server.stateLock.Unlock()
	if err := env.write(name); err == nil {
		t.Fatal("a status was written past the refusal")
	}
	server.stateLock.Lock()
	server.pushRefusals = nil
	server.stateLock.Unlock()
	if written := env.client.statusCards.written; len(written) != 0 {
		t.Errorf("the refused status counts as written: %v", written)
	}
	refused := env.record(t, name)
	other := env.writer.otherDevice(t, "other client")
	other.admitFormat2()
	if _, err := other.write(t, "notes/one", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := env.write(env.names[1]); err != nil {
		t.Fatal(err)
	}
	if after := env.record(t, name); after.PinVersion != refused.PinVersion || *after.PinChain != *refused.PinChain || after.EntryVersion != refused.EntryVersion {
		t.Errorf("another agent's write moved the record from %+v to %+v", refused, after)
	}
	if err := env.write(name); err != nil {
		t.Errorf("the next write: %v", err)
	}
}
