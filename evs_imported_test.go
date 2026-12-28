package sidecar

// A device past the export a repo was brought back from takes the import its driver signed, once, and no other word
// for a head below its pins; whatever the import does not explain stays a fork with its alarm.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A world served as a store serves a merged repo: its ref's EvsMoved with every head, and the repo's import, or the word
// that there is none, to a reader that asks.
type evsImportedTestSite struct {
	world *evsTestWorld

	stateLock sync.Mutex
	moved     []byte
	imported  *protocol.EvsImported
	askCount  int
	// what each ask for the import gets in place of its answer, nil for the answer
	unanswered func(writer http.ResponseWriter, request *http.Request)
	// whether the heads are not listed
	unlisted bool
	// whether the store is one from before imports, which serves an ask as any read and says nothing of an import
	untold bool
	// each ERASE's keys and statement, in the order taken, whether the next is refused, and whether the store holds none
	// of its keys
	erased      [][]*EvsErasedKey
	stated      []*EvsStatement
	refuses     bool
	holdsNoKeys bool
}

// The erasure ref, where the world serves none (evsTestWorld.erasureRef): every ERASE taken here, past the version the reader is pinned at.
func (self *evsImportedTestSite) serveErasures(writer http.ResponseWriter, read *protocol.EvsReadRequest) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	refId := EvsErasureRefId(self.world.repoId)
	chain := EvsChainStart(self.world.repoId, refId)
	statements := []*protocol.EvsReadFrame{}
	for index, statement := range self.stated {
		chain = EvsChainNext(chain, Id(statement.Push.GetPushId()), statement.Sha256)
		if version := uint64(index) + 1; read.GetPinVersion() < version {
			statements = append(statements, &protocol.EvsReadFrame{Statement: &protocol.EvsReadStatement{Version: version, Statement: statement.Bytes}})
		}
	}
	head := &protocol.EvsReadFrame{Head: &protocol.EvsHeadSummary{
		RefId: refId.Bytes(), RefKind: protocol.EvsRefKind_EVS_REF_ERASURE, RefMode: protocol.EvsRefMode_EVS_REF_FILE,
		Version: uint64(len(self.stated)), Chain: chain[:],
	}}
	if read.GetImported() && !self.untold {
		statements = append(statements, evsTestImportedFrame(self.world.repoId, self.imported))
	}
	for _, frame := range append(append([]*protocol.EvsReadFrame{head}, statements...), &protocol.EvsReadFrame{End: true}) {
		encoded, err := EncodeEvsReadFrame(frame)
		if err != nil {
			self.world.t.Error(err)
			return
		}
		writer.Write(encoded)
	}
}

// One ERASE, taken at the next version of the erasure ref.
func (self *evsImportedTestSite) serveErase(writer http.ResponseWriter, request *http.Request) {
	body, _ := io.ReadAll(request.Body)
	push := &protocol.EvsPushRequest{}
	if err := proto.Unmarshal(body, push); err != nil {
		self.world.t.Error(err)
	}
	statement, err := ParseEvsStatement(push.GetStatement())
	if errors.Is(err, ErrEvsFormatUnsupported) {
		statement, err = ParseEvsStatementFormat2(push.GetStatement())
	}
	if err != nil {
		self.world.t.Error(err)
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.refuses {
		writer.WriteHeader(http.StatusForbidden)
		return
	}
	if self.holdsNoKeys {
		evsTestRefuse(writer, &evsTestRefusal{
			status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOTHING_TO_ERASE},
		})
		return
	}
	if statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_ERASE) == 0 {
		self.world.t.Error("a slots/delete that is no ERASE")
	}
	payload, err := ParseEvsPayload(push.GetPayload())
	if err != nil {
		payload, err = ParseEvsPayloadFormat2(push.GetPayload())
	}
	if err != nil {
		self.world.t.Error(err)
		return
	}
	items, err := EvsPayloadItems(payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_ERASED_LIST))
	if err != nil {
		self.world.t.Error(err)
		return
	}
	keys := []*EvsErasedKey{}
	for _, item := range items {
		keys = append(keys, &EvsErasedKey{SlotId: Id(item[:len(Id{})]), KeyIndex: binary.BigEndian.Uint16(item[len(Id{}):])})
	}
	self.erased, self.stated = append(self.erased, keys), append(self.stated, statement)
	reply, _ := proto.Marshal(&protocol.EvsPushReply{Version: uint64(len(self.erased))})
	writer.Write(reply)
}

// The keys of each ERASE taken, in order.
func (self *evsImportedTestSite) erases() [][]*EvsErasedKey {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.erased)
}

// Has the next ERASE refused, or taken again.
func (self *evsImportedTestSite) refuse(refuses bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refuses = refuses
}

// Whether each ERASE from here on names keys that no slot of the store holds.
func (self *evsImportedTestSite) eraseNothing(holdsNoKeys bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.holdsNoKeys = holdsNoKeys
}

// Serves the ref as moved with imported from now on.
func (self *evsImportedTestSite) serve(moved []byte, imported *protocol.EvsImported) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.moved, self.imported = moved, imported
}

// Has each ask for the import from here on get what unanswered writes, or with nil its answer again.
func (self *evsImportedTestSite) leaveUnanswered(unanswered func(writer http.ResponseWriter, request *http.Request)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unanswered = unanswered
}

// Whether the store gives no listing of its heads from here on.
func (self *evsImportedTestSite) leaveUnlisted(unlisted bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unlisted = unlisted
}

// Makes the store one from before imports, or one that knows them again.
func (self *evsImportedTestSite) leaveUntold(untold bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.untold = untold
}

// How often the import was asked for.
func (self *evsImportedTestSite) asks() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.askCount
}

// Serves erasures, the moved head and the import itself, and has the world answer the rest.
func (self *evsImportedTestSite) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if strings.HasSuffix(request.URL.Path, "/slots/delete") {
		self.serveErase(writer, request)
		return
	}
	if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/read") {
		self.stateLock.Lock()
		unlisted := self.unlisted && strings.HasSuffix(request.URL.Path, "/refs")
		self.stateLock.Unlock()
		if unlisted {
			writer.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		self.world.ServeHTTP(writer, request)
		return
	}
	body, _ := io.ReadAll(request.Body)
	request.Body = io.NopCloser(bytes.NewReader(body))
	read := &protocol.EvsReadRequest{}
	if err := proto.Unmarshal(body, read); err != nil {
		self.world.t.Error(err)
	}
	if erasureRefId := EvsErasureRefId(self.world.repoId); bytes.Equal(read.GetRefId(), erasureRefId.Bytes()) && self.world.otherOfId(erasureRefId) == nil {
		self.serveErasures(writer, read)
		return
	}
	extra := []*protocol.EvsReadFrame{}
	self.stateLock.Lock()
	if self.moved != nil && bytes.Equal(read.GetRefId(), self.world.refId.Bytes()) {
		extra = append(extra, evsTestReseedFrame(self.world.refId, self.moved))
	}
	if read.GetImported() {
		self.askCount += 1
		if !self.untold {
			extra = append(extra, evsTestImportedFrame(self.world.repoId, self.imported))
		}
	}
	unanswered := self.unanswered
	self.stateLock.Unlock()
	if read.GetImported() && unanswered != nil {
		unanswered(writer, request)
		return
	}
	recorder := httptest.NewRecorder()
	self.world.ServeHTTP(recorder, request)
	writer.WriteHeader(recorder.Code)
	if recorder.Code != http.StatusOK {
		writer.Write(recorder.Body.Bytes())
		return
	}
	frames := NewEvsReadFrames(recorder.Body)
	for {
		frame, err := frames.Next()
		if err == io.EOF {
			return
		}
		if err != nil {
			self.world.t.Error(err)
			return
		}
		if frame.GetObject().GetKind() == protocol.EvsReadObjectKind_EVS_READ_OBJECT_IMPORTED {
			// the site's own word of the import stands for the world's
			continue
		}
		if frame.GetEnd() {
			for _, one := range extra {
				encoded, err := EncodeEvsReadFrame(one)
				if err != nil {
					self.world.t.Error(err)
					return
				}
				writer.Write(encoded)
			}
		}
		encoded, err := EncodeEvsReadFrame(frame)
		if err != nil {
			self.world.t.Error(err)
			return
		}
		writer.Write(encoded)
	}
}

// What evs gives a reader that asks for the repo's import: imported, or with nil the word that there is none.
func evsTestImportedFrame(repoId Id, imported *protocol.EvsImported) *protocol.EvsReadFrame {
	object := &protocol.EvsReadObject{Kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_IMPORTED, Id: repoId.Bytes(), Missing: imported == nil}
	if imported != nil {
		object.Body, _ = proto.Marshal(imported)
	}
	return &protocol.EvsReadFrame{Object: object}
}

// EvsImported.refs over the refs given.
func evsImportedTestRows(refs ...*EvsPin) []byte {
	slices.SortFunc(refs, func(a *EvsPin, b *EvsPin) int { return a.RefId.Cmp(b.RefId) })
	rows := []byte{}
	for _, ref := range refs {
		rows = append(rows, ref.RefId.Bytes()...)
		rows = binary.BigEndian.AppendUint64(rows, ref.Version)
		rows = append(rows, ref.Chain[:]...)
	}
	return rows
}

// A device's world as an export meets it: two files at version 2, where the export was taken, and the history the device
// and others went on with in the old store.
type evsImportedTestCase struct {
	world  *evsTestWorld
	site   *evsImportedTestSite
	admin  *evsTestSigner
	export *evsTestWorldSnapshot
	// the head the export held
	version uint64
	chain   [sha256.Size]byte
	at      time.Time
}

// A repo exported after its first pushes and pushed to again since, and the site that serves it.
func newEvsImportedTestCase(t *testing.T) *evsImportedTestCase {
	t.Helper()
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("a 1")}, &evsTestChange{path: "b.txt", content: []byte("b 1")})
	world.push(&evsTestChange{path: "a.txt", content: []byte("a 2")})
	self := &evsImportedTestCase{
		world: world, site: &evsImportedTestSite{world: world}, admin: evsMovedTestAdmin(world), export: world.snapshot(),
		at: time.Date(2026, time.March, 2, 9, 0, 0, 0, time.UTC),
	}
	self.version, self.chain = world.head()
	world.push(&evsTestChange{path: "a.txt", content: []byte("a after the export")})
	world.push(&evsTestChange{path: "b.txt", content: []byte("b after the export")})
	return self
}

// A device that read the old store to its end.
func (self *evsImportedTestCase) device(t *testing.T, store SidecarStore) *evsTestClient {
	t.Helper()
	device := evsTestReaderThrough(t, self.world, self.site, store, self.world.gkm, evsTestId("device"))
	for path, content := range map[string]string{"a.txt": "a after the export", "b.txt": "b after the export"} {
		if got, _, err := evsTestRead(t, device, self.world, path); err != nil || string(got) != content {
			t.Fatalf("%s in the old store: %q %v", path, got, err)
		}
	}
	return device
}

// The export read into the store in use, with its ref's EvsMoved and, for an import, its driver's statement by signer.
func (self *evsImportedTestCase) bringBack(t *testing.T, signer *evsTestSigner) {
	t.Helper()
	self.world.restore(self.export)
	args := evsMovedTestArgs(self.world, self.version, self.chain)
	moved, err := SignEvsMoved(EvsMovedSign(self.admin.sign), args)
	if err != nil {
		t.Fatal(err)
	}
	var imported *protocol.EvsImported
	if signer != nil {
		imported, err = SignEvsImported(signer.sign, self.world.repoId, self.world.config.Pin(), &EvsImportedArgs{
			MigrationId: args.MigrationId, SourceGenesisSha256: args.SourceGenesisSha256, ExportTime: self.at,
			Refs: evsImportedTestRows(&EvsPin{RefId: self.world.refId, Version: self.version, Chain: self.chain}),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	self.site.serve(moved, imported)
}

// How many alarms device raised of the store or of a head.
func evsImportedTestAlarms(device *evsTestClient) int {
	return len(device.eventsOf(SidecarEventEvsAlarm)) + len(device.eventsOf(SidecarEventHeadAlarm))
}

// A device that used the old store past its export reads the repo the export brought back, whether the new store's head
// lies below the device's pin or past it: under the driver's statement its pin falls once, as a loss that names the
// import, and the files read as the store in use has them, with no alarm.
func TestEvsImportLetsADevicePastTheExportReadOn(t *testing.T) {
	for _, laterPushes := range []int{0, 1, 5} {
		check := newEvsImportedTestCase(t)
		world := check.world
		device := check.device(t, newEvsTestStore(t))
		check.bringBack(t, check.admin)
		want := "a 2"
		for range laterPushes {
			want = "a in the new store"
			world.push(&evsTestChange{path: "a.txt", content: []byte(want)})
		}
		for path, content := range map[string]string{"a.txt": want, "b.txt": "b 1"} {
			if got, _, err := evsTestRead(t, device, world, path); err != nil || string(got) != content {
				t.Fatalf("%s after the import and %d pushes: %q %v, want %q", path, laterPushes, got, err, content)
			}
		}
		headVersion, headChain := world.head()
		pin, _, _ := device.client.pins.Pin(world.repoId, world.refId)
		if pin.Version != headVersion || pin.Chain != headChain || pin.Loss == nil || pin.Loss.FromVersion != 4 || !bytes.Equal(pin.Loss.IncidentId, evsTestId("migration").Bytes()) {
			t.Errorf("the pin after %d pushes: %+v, loss %+v", laterPushes, pin, pin.Loss)
		}
		imports, err := device.client.pins.Imports(world.repoId)
		if err != nil || len(imports) != 1 || !imports[0].Settled || !imports[0].ExportTime.Equal(check.at) || len(imports[0].Losses) != 1 ||
			*imports[0].Losses[0] != (EvsImportLoss{RefId: world.refId, FromVersion: 4, Version: check.version}) {
			t.Errorf("what the device holds of the import: %+v %v", imports, err)
		}
		if alarms := evsImportedTestAlarms(device); alarms != 0 {
			t.Errorf("%d alarms after the import and %d pushes", alarms, laterPushes)
		}
		if asks := check.site.asks(); asks != 1 {
			t.Errorf("the device asked for the import %d times", asks)
		}
	}
}

// A read that met a head below its pin, with no word of a merge, and lost the repo's pins while it waited for the repo's
// turn, as where the repo is shredded, has nothing to settle: no import is asked for or kept.
func TestEvsImportSettlesNothingOnceThePinsWent(t *testing.T) {
	check := newEvsImportedTestCase(t)
	world := check.world
	device := check.device(t, newEvsTestStore(t))
	looks := 0
	due := func() (bool, error) {
		looks += 1
		if looks == 2 {
			// the look a read takes again once it has the turn
			return true, device.client.pins.Forget(world.repoId)
		}
		return true, nil
	}
	took, err := device.client.takeImport(t.Context(), world.repoId, world.refId, nil, due)
	if took || err != nil || looks != 2 {
		t.Fatalf("a settlement of a repo with no pins: %t, %v after %d looks", took, err, looks)
	}
	if kept, err := device.client.pins.Imports(world.repoId); err != nil || len(kept) != 0 {
		t.Errorf("the imports kept: %+v, %v", kept, err)
	}
	if asks := check.site.asks(); asks != 0 {
		t.Errorf("the store was asked for an import %d times", asks)
	}
}

// The imports of a repo stand in the order they came, whichever of them is written again.
func TestEvsImportsStandInTheOrderTheyCame(t *testing.T) {
	check := newEvsImportedTestCase(t)
	repoId, pins := check.world.repoId, check.device(t, newEvsTestStore(t)).client.pins
	exports := []Id{evsTestId("the first export"), evsTestId("the second export")}
	for _, migrationId := range append(slices.Clone(exports), exports[0]) {
		if err := pins.keepImport(repoId, &EvsImportTaken{MigrationId: migrationId, At: check.at, Settled: true}); err != nil {
			t.Fatal(err)
		}
	}
	imports, err := pins.Imports(repoId)
	if err != nil || len(imports) != 2 || imports[0].MigrationId != exports[0] || imports[1].MigrationId != exports[1] {
		t.Fatalf("the imports after the first was written again: %+v, %v", imports, err)
	}
}

// The statement lowers a device's pins once: what the store serves later below them is a rollback, refused and alarmed,
// on this device started again, and on one that held no pin of the repo when it first met the import.
func TestEvsImportIsTakenOnce(t *testing.T) {
	check := newEvsImportedTestCase(t)
	world := check.world
	store, newStore := newEvsTestStore(t), newEvsTestStore(t)
	device := check.device(t, store)
	check.bringBack(t, check.admin)
	brought := world.snapshot()
	if _, _, err := evsTestRead(t, device, world, "a.txt"); err != nil {
		t.Fatal(err)
	}
	fresh := evsTestReaderThrough(t, world, check.site, newStore, world.gkm, evsTestId("new device"))
	world.push(&evsTestChange{path: "a.txt", content: []byte("a in the new store")})
	for _, reader := range []*evsTestClient{device, fresh} {
		if got, _, err := evsTestRead(t, reader, world, "a.txt"); err != nil || string(got) != "a in the new store" {
			t.Fatalf("a.txt in the new store: %q %v", got, err)
		}
	}

	world.restore(brought)
	again := evsTestReaderThrough(t, world, check.site, store, world.gkm, evsTestId("device"))
	for label, reader := range map[string]*evsTestClient{"the device": device, "the device started again": again, "a new device": fresh} {
		if _, _, err := evsTestRead(t, reader, world, "a.txt"); !errors.Is(err, ErrEvsHeadForked) {
			t.Errorf("%s took a rollback of the new store: %v", label, err)
		}
		if pin, _, _ := reader.client.pins.Pin(world.repoId, world.refId); pin.Version != 3 {
			t.Errorf("%s: the pin fell to %d", label, pin.Version)
		}
	}
	if evsImportedTestAlarms(device) == 0 || evsImportedTestAlarms(fresh) == 0 {
		t.Error("a rollback of the new store raised no alarm")
	}
}

// A pin falls under no other word: a merge that is no import, a statement no admin of the repo signed, one whose refs are
// not the ones signed, and a history that shares no version with the device's refuse the head as a fork, as ever.
func TestEvsImportRefusesWhatItsDriverDidNotSign(t *testing.T) {
	stranger := newEvsTestSigner("not an admin")
	for _, c := range []struct {
		label  string
		signer func(check *evsImportedTestCase) *evsTestSigner
		change func(check *evsImportedTestCase)
	}{
		{label: "a merge that is no import", signer: func(*evsImportedTestCase) *evsTestSigner { return nil }},
		{label: "a stranger's statement", signer: func(*evsImportedTestCase) *evsTestSigner { return stranger }},
		{label: "other refs than the ones signed", change: func(check *evsImportedTestCase) {
			check.site.imported.Refs = evsImportedTestRows(&EvsPin{RefId: check.world.refId, Version: 1, Chain: check.chain})
		}},
		{label: "another repo's statement", change: func(check *evsImportedTestCase) {
			imported, err := SignEvsImported(check.admin.sign, evsTestId("another repo"), check.world.config.Pin(), &EvsImportedArgs{
				MigrationId: evsTestId("migration"), SourceGenesisSha256: bytes.Repeat([]byte{1}, sha256.Size), ExportTime: check.at,
			})
			if err != nil {
				t.Fatal(err)
			}
			check.site.imported = imported
		}},
		{label: "another move's statement", change: func(check *evsImportedTestCase) {
			imported, err := SignEvsImported(check.admin.sign, check.world.repoId, check.world.config.Pin(), &EvsImportedArgs{
				MigrationId: evsTestId("another move"), SourceGenesisSha256: bytes.Repeat([]byte{1}, sha256.Size), ExportTime: check.at,
			})
			if err != nil {
				t.Fatal(err)
			}
			check.site.imported = imported
		}},
	} {
		check := newEvsImportedTestCase(t)
		device := check.device(t, newEvsTestStore(t))
		signer := check.admin
		if c.signer != nil {
			signer = c.signer(check)
		}
		check.bringBack(t, signer)
		if c.change != nil {
			c.change(check)
		}
		if _, _, err := evsTestRead(t, device, check.world, "a.txt"); !errors.Is(err, ErrEvsHeadForked) {
			t.Errorf("%s: %v", c.label, err)
		}
		if pin, _, _ := device.client.pins.Pin(check.world.repoId, check.world.refId); pin.Version != 4 || pin.Loss != nil {
			t.Errorf("%s: the pin fell to %d", c.label, pin.Version)
		}
	}
}

// A service that shows a head below the pin and leaves the ask for an import that would explain it with no answer, each
// time, hides nothing by it: the head is refused as the fork it is, with the alarm and the ask's failure in its words,
// whether or not it shows a merge beside the head. It is not asked at every read, and once it answers again the import
// is taken as ever.
func TestEvsImportAskWithNoAnswerLeavesTheAlarm(t *testing.T) {
	for label, unanswered := range map[string]func(writer http.ResponseWriter, request *http.Request){
		"an ask cut off":     func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusOK) },
		"an ask refused":     func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusForbidden) },
		"a service in error": func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusServiceUnavailable) },
		"an answer of junk":  func(writer http.ResponseWriter, _ *http.Request) { writer.Write([]byte("no frames at all")) },
	} {
		for _, merged := range []bool{false, true} {
			check := newEvsImportedTestCase(t)
			world := check.world
			device := check.device(t, newEvsTestStore(t))
			check.bringBack(t, check.admin)
			moved := check.site.moved
			if !merged {
				check.site.serve(nil, check.site.imported)
			}
			check.site.leaveUnanswered(unanswered)
			_, _, err := evsTestRead(t, device, world, "a.txt")
			if !errors.Is(err, ErrEvsHeadForked) || !strings.Contains(err.Error(), "the ask for an import") {
				t.Errorf("%s, merged %t: %v", label, merged, err)
			}
			if alarms := evsImportedTestAlarms(device); alarms == 0 {
				t.Errorf("%s, merged %t: a head below the pin raised no alarm", label, merged)
			}
			asked := check.site.asks()
			if _, _, err := evsTestRead(t, device, world, "a.txt"); !errors.Is(err, ErrEvsHeadForked) {
				t.Errorf("%s, merged %t, read again: %v", label, merged, err)
			}
			if asks := check.site.asks(); asks != asked {
				t.Errorf("%s, merged %t: the next read asked %d times more", label, merged, asks-asked)
			}
			if pin, _, _ := device.client.pins.Pin(world.repoId, world.refId); pin.Version != 4 || pin.Loss != nil {
				t.Errorf("%s, merged %t: the pin fell to %d", label, merged, pin.Version)
			}

			check.site.serve(moved, check.site.imported)
			check.site.leaveUnanswered(nil)
			device.clock.advance(device.client.settings.ImportAskAgainInterval)
			if got, _, err := evsTestRead(t, device, world, "a.txt"); err != nil || string(got) != "a 2" {
				t.Errorf("%s, merged %t, once the ask is answered: %q %v", label, merged, got, err)
			}
		}
	}
}

// A store from before imports serves the ask for one as any read, with neither an import nor the word that there is none.
// That is no word that the repo came by none: the head is the fork it is for now, nothing is settled, and once the store
// knows imports the device takes this one as ever, whether or not the store shows a merge beside the head.
func TestEvsImportIsAskedForAgainOfAStoreFromBeforeImports(t *testing.T) {
	for _, merged := range []bool{false, true} {
		check := newEvsImportedTestCase(t)
		world := check.world
		device := check.device(t, newEvsTestStore(t))
		check.bringBack(t, check.admin)
		moved := check.site.moved
		if !merged {
			check.site.serve(nil, check.site.imported)
		}
		check.site.leaveUntold(true)
		if _, _, err := evsTestRead(t, device, world, "a.txt"); !errors.Is(err, ErrEvsHeadForked) || !strings.Contains(err.Error(), "the ask for an import") {
			t.Errorf("merged %t, of a store from before imports: %v", merged, err)
		}
		if check.site.asks() == 0 {
			t.Fatalf("merged %t: the device asked for no import", merged)
		}
		if imports, err := device.client.pins.Imports(world.repoId); err != nil || len(imports) != 0 {
			t.Errorf("merged %t: a store that said nothing of an import settled %+v %v", merged, imports, err)
		}

		check.site.serve(moved, check.site.imported)
		check.site.leaveUntold(false)
		device.clock.advance(device.client.settings.ImportAskAgainInterval)
		if got, _, err := evsTestRead(t, device, world, "a.txt"); err != nil || string(got) != "a 2" {
			t.Errorf("merged %t, once the store knows imports: %q %v", merged, got, err)
		}
	}
}

// A clock that ends each wait of one length as soon as it is armed, and no other.
type evsImportedTestClock struct {
	*evsTestClock
	ends time.Duration
}

// Ends the one length of wait at once; any other is the clock's.
func (self *evsImportedTestClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	if timeout != self.ends {
		return self.evsTestClock.AfterFunc(timeout, function)
	}
	go function()
	return func() bool { return false }
}

// A service that holds the ask for the import open uses up neither the read nor its caller's time: the ask ends with
// half of what the caller has left, and the head is refused as the fork it is.
func TestEvsImportAskHeldOpenLeavesTheAlarm(t *testing.T) {
	check := newEvsImportedTestCase(t)
	device := check.device(t, newEvsTestStore(t))
	check.bringBack(t, check.admin)
	check.site.leaveUnanswered(func(_ http.ResponseWriter, request *http.Request) { <-request.Context().Done() })
	// far past the real time, so the caller's own end never comes in this test
	device.clock.advance(10 * 365 * 24 * time.Hour)
	ctx, cancel := context.WithDeadline(t.Context(), device.clock.Now().Add(4*time.Second))
	defer cancel()
	// an ask that is never ended fails the checks below in place of holding up the tests after it
	guard, end := context.WithTimeout(t.Context(), 30*time.Second)
	defer end()
	defer context.AfterFunc(guard, cancel)()
	device.client.clock = &evsImportedTestClock{evsTestClock: device.clock, ends: 2 * time.Second}
	_, err := device.client.Repo(check.world.repoId).ReadHead(ctx, &EvsReadArgs{Path: "a.txt"}, io.Discard)
	if !errors.Is(err, ErrEvsHeadForked) || evsImportedTestAlarms(device) == 0 {
		t.Errorf("a held ask: %v, %d alarms", err, evsImportedTestAlarms(device))
	}
	if ctx.Err() != nil {
		t.Error("the held ask used up its caller's time")
	}
}

// A read of device whose caller goes once the ask for the import has stood open for stood.
func (self *evsImportedTestCase) leaveAsk(t *testing.T, device *evsTestClient, stood time.Duration) error {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	self.site.leaveUnanswered(func(_ http.ResponseWriter, request *http.Request) {
		device.clock.advance(stood)
		cancel()
		<-request.Context().Done()
	})
	_, err := device.client.Repo(self.world.repoId).ReadHead(ctx, &EvsReadArgs{Path: "a.txt"}, io.Discard)
	// the caller goes at once, and the work it left notes how long its ask stood once it ends too
	turn := device.client.pins.importTurn(self.world.repoId)
	turn <- struct{}{}
	<-turn
	return err
}

// A read whose caller goes while the store is asked for the import says nothing of the store: it ends as its caller did,
// with no alarm, however long after another such read, and the next read asks at once. A store that holds each ask open
// until the caller goes keeps the alarm away by it no longer, in all, than the bound a reader waits for its log.
func TestEvsImportAskItsCallerLeftRaisesNoAlarm(t *testing.T) {
	check := newEvsImportedTestCase(t)
	device := check.device(t, newEvsTestStore(t))
	check.bringBack(t, check.admin)
	for range 2 {
		if err := check.leaveAsk(t, device, time.Second); !errors.Is(err, context.Canceled) || errors.Is(err, ErrEvsHeadForked) || evsImportedTestAlarms(device) != 0 {
			t.Fatalf("a read its caller left: %v, %d alarms", err, evsImportedTestAlarms(device))
		}
		device.clock.advance(device.client.settings.AuthPinWaitTimeout)
	}
	if asks := check.site.asks(); asks != 2 {
		t.Errorf("two reads asked for the import %d times", asks)
	}
	check.site.leaveUnanswered(nil)
	if got, _, err := evsTestRead(t, device, check.world, "a.txt"); err != nil || string(got) != "a 2" {
		t.Errorf("the next read: %q %v", got, err)
	}

	held := newEvsImportedTestCase(t)
	reader := held.device(t, newEvsTestStore(t))
	held.bringBack(t, held.admin)
	stood := reader.client.settings.ImportAskTimeout
	for all := stood; all < reader.client.settings.AuthPinWaitTimeout; all += stood {
		if err := held.leaveAsk(t, reader, stood); evsImportedTestAlarms(reader) != 0 {
			t.Fatalf("within the bound: %v, %d alarms", err, evsImportedTestAlarms(reader))
		}
	}
	if err := held.leaveAsk(t, reader, stood); err == nil {
		t.Error("the read past the bound found nothing wrong")
	}
	// a shared read's work has nobody left to tell, so the next read is told, with no ask of its own, however late it comes
	reader.clock.advance(reader.client.settings.ImportAskAgainInterval + time.Hour)
	asks := held.site.asks()
	if _, _, err := evsTestRead(t, reader, held.world, "a.txt"); !errors.Is(err, ErrEvsHeadForked) || evsImportedTestAlarms(reader) == 0 || held.site.asks() != asks {
		t.Errorf("the read after the bound: %v, %d alarms, %d more asks", err, evsImportedTestAlarms(reader), held.site.asks()-asks)
	}
}

// A repo whose import is being settled, its ask held open by the store, holds up no read of another repo that came back
// from the same export.
func TestEvsImportOfOneRepoWaitsForNoOther(t *testing.T) {
	check := newEvsImportedTestCase(t)
	device := check.device(t, newEvsTestStore(t))
	check.bringBack(t, check.admin)
	device.client.pins.importTurn(evsTestId("another repo")) <- struct{}{}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var content bytes.Buffer
	if _, err := device.client.Repo(check.world.repoId).ReadHead(ctx, &EvsReadArgs{Path: "a.txt"}, &content); err != nil || content.String() != "a 2" {
		t.Errorf("a read while another repo's import is settled: %q %v", content.String(), err)
	}
}

// What an ask learned of the store the client has left since says nothing of the store in use. A head that store served
// below the pin, with the word that it keeps no import, is the fork it is, and the next read asks the store in use at once.
// Where the store left had answered nothing, or its word would be kept as the end of a merge, the read itself goes on at the
// store in use and takes its import there, with no alarm over a head nobody judged.
func TestEvsImportAnswerOfTheStoreLeftIsForgotten(t *testing.T) {
	for _, c := range []struct{ answered, merged, forked bool }{{answered: true, forked: true}, {answered: true, merged: true}, {}, {merged: true}} {
		check := newEvsImportedTestCase(t)
		device := check.device(t, newEvsTestStore(t))
		check.bringBack(t, check.admin)
		if !c.merged {
			check.site.serve(nil, check.site.imported)
		}
		check.site.leaveUnanswered(func(writer http.ResponseWriter, request *http.Request) {
			device.client.pins.forgetImportAsked()
			if !c.forked {
				// from here on the store in use, which answers each ask
				check.site.leaveUnanswered(nil)
			}
			if !c.answered {
				writer.WriteHeader(http.StatusForbidden)
				return
			}
			// as a store that keeps none
			(&evsImportedTestSite{world: check.world}).ServeHTTP(writer, request)
		})
		if c.forked {
			if _, _, err := evsTestRead(t, device, check.world, "a.txt"); !errors.Is(err, ErrEvsHeadForked) {
				t.Fatalf("%+v: a head of the store left: %v", c, err)
			}
			check.site.leaveUnanswered(nil)
		}
		if got, _, err := evsTestRead(t, device, check.world, "a.txt"); err != nil || string(got) != "a 2" {
			t.Errorf("%+v: the store in use: %q %v", c, got, err)
		}
		if alarms := evsImportedTestAlarms(device); !c.forked && alarms != 0 {
			t.Errorf("%+v: %d alarms", c, alarms)
		}
		if pin, _, _ := device.client.pins.Pin(check.world.repoId, check.world.refId); pin.Loss == nil {
			t.Errorf("%+v: the pin did not fall: %+v", c, pin)
		}
	}
}

// An ask that the store left never answered says nothing of the head it served either. That head is not refused as a fork
// by the word of the store in use, which holds what this device read and came by no import: the read goes on there.
func TestEvsImportNotLearnedOfTheStoreLeftRaisesNoAlarm(t *testing.T) {
	check := newEvsImportedTestCase(t)
	world := check.world
	device := check.device(t, newEvsTestStore(t))
	inUse := world.snapshot()
	check.bringBack(t, nil)
	check.site.serve(nil, nil)
	check.site.leaveUnanswered(func(writer http.ResponseWriter, _ *http.Request) {
		device.client.pins.forgetImportAsked()
		check.site.leaveUnanswered(nil)
		world.restore(inUse)
		writer.WriteHeader(http.StatusForbidden)
	})
	if got, _, err := evsTestRead(t, device, world, "a.txt"); err != nil || string(got) != "a after the export" || evsImportedTestAlarms(device) != 0 {
		t.Errorf("a read whose store was left: %q %v, %d alarms", got, err, evsImportedTestAlarms(device))
	}
	if pin, _, _ := device.client.pins.Pin(world.repoId, world.refId); pin.Version != 4 || pin.Loss != nil {
		t.Errorf("the pin fell: %+v", pin)
	}
}

// The client leaves the store whose heads an import is judged on, before the pins fall by them. The store in use holds what
// this device read, so no pin falls there, and nothing is told of a loss.
func TestEvsImportJudgedOnTheHeadsOfTheStoreLeftLosesNothing(t *testing.T) {
	check := newEvsImportedTestCase(t)
	world := check.world
	var device *evsTestClient
	var inUse *evsTestWorldSnapshot
	var leaves atomic.Bool
	device = evsTestReaderThrough(t, world, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		check.site.ServeHTTP(writer, request)
		if request.Method == http.MethodGet && strings.HasSuffix(request.URL.Path, "/refs") && leaves.CompareAndSwap(true, false) {
			world.restore(inUse)
			check.site.serve(nil, nil)
			device.client.pins.forgetImportAsked()
		}
	}), newEvsTestStore(t), world.gkm, evsTestId("device"))
	if got, _, err := evsTestRead(t, device, world, "a.txt"); err != nil || string(got) != "a after the export" {
		t.Fatalf("a.txt before: %q %v", got, err)
	}
	inUse = world.snapshot()
	check.bringBack(t, check.admin)
	check.site.serve(nil, check.site.imported)
	leaves.Store(true)
	if got, _, err := evsTestRead(t, device, world, "a.txt"); err != nil || string(got) != "a after the export" || leaves.Load() {
		t.Errorf("a.txt in the store in use: %q %v, its heads never listed %t", got, err, leaves.Load())
	}
	if pin, _, _ := device.client.pins.Pin(world.repoId, world.refId); pin.Version != 4 || pin.Loss != nil {
		t.Errorf("the pin fell: %+v", pin)
	}
	if imports, err := device.client.pins.Imports(world.repoId); err != nil || len(imports) != 0 || evsImportedTestAlarms(device) != 0 {
		t.Errorf("an import of the store left is kept: %+v %v, %d alarms", imports, err, evsImportedTestAlarms(device))
	}
}

// A head read at a store that the client has left since, as a read finds that waited for another's ask, is no matter for
// the store in use: that one is asked nothing of it, and the read is made again.
func TestEvsImportOfAHeadReadAtTheStoreLeftIsNotAsked(t *testing.T) {
	check := newEvsImportedTestCase(t)
	device := check.device(t, newEvsTestStore(t))
	check.bringBack(t, check.admin)
	left := false
	fell, err := device.client.takeImport(t.Context(), check.world.repoId, check.world.refId, nil, func() (bool, error) {
		if !left {
			left = true
			device.client.pins.forgetImportAsked()
		}
		return true, nil
	})
	if fell || !errors.Is(err, ErrEvsReadStale) || check.site.asks() != 0 {
		t.Errorf("a head of the store left: fell %t, %v, %d asks", fell, err, check.site.asks())
	}
}

// Two reads of a repo at once can each be served a head below the pin, which a third call of the device raised while they
// were under way: one asks for an import and the other waits for that answer. The word that evs keeps none lowers
// nothing, so the one that waited goes on with its head; it was refused as stale, which a read of a file's content told
// the person. Where the answer is an import that lowered the ref, it is read again.
func TestEvsImportAskWaitedForLeavesAReadStaleOnlyWhereItsPinFell(t *testing.T) {
	for _, imported := range []bool{false, true} {
		check := newEvsImportedTestCase(t)
		device := check.device(t, newEvsTestStore(t))
		if imported {
			check.bringBack(t, check.admin)
		}
		pins, repoId, refId := device.client.pins, check.world.repoId, check.world.refId
		// what takeImportServed asks of a head served at the export's version
		due := func() (bool, error) {
			pin, held, err := pins.Pin(repoId, refId)
			return err == nil && held && check.version < pin.Version && !pins.importAsked(repoId), err
		}
		looks := 0
		fell, err := device.client.takeImport(t.Context(), repoId, refId, nil, func() (bool, error) {
			looks += 1
			ok, err := due()
			if looks == 1 {
				// the other read has its turn first, after this one saw its head
				if otherFell, err := device.client.takeImport(t.Context(), repoId, refId, nil, due); err != nil || otherFell != imported {
					t.Errorf("imported %t: the read that asked: fell %t, %v", imported, otherFell, err)
				}
			}
			return ok, err
		})
		if err != nil || fell != imported || looks != 2 || check.site.asks() != 1 {
			t.Errorf("imported %t: the read that waited: fell %t, %v, %d looks, %d asks", imported, fell, err, looks, check.site.asks())
		}
	}
}

// A store in use that answers no ask for a while, but whose heads hide nothing, is read on in, and the pins rise there.
// Once it answers, the import takes none of that history for a loss, nor that of a ref made since, which the export does
// not name: only what the old store alone held falls.
func TestEvsImportAnsweredLateLosesNothingOfTheStoreInUse(t *testing.T) {
	check := newEvsImportedTestCase(t)
	world := check.world
	world.restore(check.export)
	device := evsTestReaderThrough(t, world, check.site, newEvsTestStore(t), world.gkm, evsTestId("device"))
	if got, _, err := evsTestRead(t, device, world, "a.txt"); err != nil || string(got) != "a 2" {
		t.Fatalf("a.txt in the old store: %q %v", got, err)
	}
	old := evsTestId("a branch of the old store")
	if err := device.client.pins.Raise(&EvsPin{RepoId: world.repoId, RefId: old, Version: 3, Chain: sha256.Sum256(old[:])}); err != nil {
		t.Fatal(err)
	}
	check.bringBack(t, check.admin)
	check.site.leaveUnanswered(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusServiceUnavailable) })
	world.push(&evsTestChange{path: "a.txt", content: []byte("a in the new store")})
	if got, _, err := evsTestRead(t, device, world, "a.txt"); err != nil || string(got) != "a in the new store" {
		t.Fatalf("a.txt in the new store, its import not known: %q %v", got, err)
	}
	// two refs made in the new store and read there to their third version, one nearer its start since, one its head
	made := []Id{}
	for name, laterPushes := range map[string]int{"made there": 5, "made there too": 1} {
		ref := world.otherRef([]byte(name))
		for range 3 {
			ref.push(&evsTestChange{path: "c.txt", content: []byte("c in the new store")})
		}
		version, chain := ref.head()
		if err := device.client.pins.Raise(&EvsPin{RepoId: world.repoId, RefId: ref.refId, Version: version, Chain: chain}); err != nil {
			t.Fatal(err)
		}
		for range laterPushes {
			ref.push(&evsTestChange{path: "c.txt", content: []byte("c later in the new store")})
		}
		made = append(made, ref.refId)
	}
	world.push(&evsTestChange{path: "a.txt", content: []byte("a again in the new store")})

	check.site.leaveUnanswered(nil)
	device.clock.advance(device.client.settings.ImportAskAgainInterval)
	if got, _, err := evsTestRead(t, device, world, "a.txt"); err != nil || string(got) != "a again in the new store" {
		t.Fatalf("a.txt once the ask is answered: %q %v", got, err)
	}
	if pin, _, _ := device.client.pins.Pin(world.repoId, world.refId); pin.Version != 4 || pin.Loss != nil {
		t.Errorf("the pin that rose in the new store: %+v, loss %+v", pin, pin.Loss)
	}
	for _, refId := range made {
		if pin, _, _ := device.client.pins.Pin(world.repoId, refId); pin.Version != 3 || pin.Loss != nil {
			t.Errorf("the pin of a ref made in the new store: %+v, loss %+v", pin, pin.Loss)
		}
	}
	if pin, _, _ := device.client.pins.Pin(world.repoId, old); pin.Version != 0 || pin.Loss == nil {
		t.Errorf("the pin of a ref the old store alone held: %+v", pin)
	}
	imports, err := device.client.pins.Imports(world.repoId)
	if err != nil || len(imports) != 1 || !imports[0].Settled || len(imports[0].Losses) != 1 || *imports[0].Losses[0] != (EvsImportLoss{RefId: old, FromVersion: 3}) {
		t.Errorf("what the device holds of the import: %+v %v", imports, err)
	}
	if alarms := evsImportedTestAlarms(device); alarms != 0 {
		t.Errorf("%d alarms", alarms)
	}
}

// Whether a pin past the export is a loss is judged on the store's own heads, so while it does not list them no pin
// falls, and a head below one is the fork it is with no import.
func TestEvsImportLowersNoPinBeforeTheStoreListsItsHeads(t *testing.T) {
	check := newEvsImportedTestCase(t)
	world := check.world
	device := check.device(t, newEvsTestStore(t))
	check.bringBack(t, check.admin)
	check.site.leaveUnlisted(true)
	if _, _, err := evsTestRead(t, device, world, "a.txt"); !errors.Is(err, ErrEvsHeadForked) || !strings.Contains(err.Error(), "the ask for an import") {
		t.Errorf("with no listing: %v", err)
	}
	if pin, _, _ := device.client.pins.Pin(world.repoId, world.refId); pin.Version != 4 || pin.Loss != nil {
		t.Errorf("the pin with no listing: %+v", pin)
	}
	if imports, err := device.client.pins.Imports(world.repoId); err != nil || len(imports) != 0 {
		t.Errorf("what the device holds of an import it could not judge: %+v %v", imports, err)
	}
	check.site.leaveUnlisted(false)
	device.clock.advance(device.client.settings.ImportAskAgainInterval)
	if got, _, err := evsTestRead(t, device, world, "a.txt"); err != nil || string(got) != "a 2" {
		t.Errorf("once the heads are listed: %q %v", got, err)
	}
	if pin, _, _ := device.client.pins.Pin(world.repoId, world.refId); pin.Loss == nil || pin.Loss.FromVersion != 4 {
		t.Errorf("the pin once the heads are listed: %+v", pin)
	}
}

// An import signed at a position this device's log has not reached may be a true one the log is about to explain, so the
// read waits with no alarm; past the bound a reader waits for its log, it explains nothing, and the alarm stands. That
// bound begins as the statement is first seen, not with a read whose caller left before.
func TestEvsImportSignedAheadOfTheLogWaitsOnlyItsBound(t *testing.T) {
	for _, left := range []bool{false, true} {
		evsImportedTestAhead(t, left)
	}
}

// The case above, with left after a read that its caller left as long before as the bound.
func evsImportedTestAhead(t *testing.T, left bool) {
	t.Helper()
	check := newEvsImportedTestCase(t)
	world := check.world
	device := check.device(t, newEvsTestStore(t))
	check.bringBack(t, check.admin)
	ahead := proto.Clone(world.config.Pin()).(*bridge.AuthPin)
	ahead.Version += 5
	world.config.aheadFrom = ahead.Version
	imported, err := SignEvsImported(check.admin.sign, world.repoId, ahead, &EvsImportedArgs{
		MigrationId: evsTestId("migration"), SourceGenesisSha256: evsMovedTestArgs(world, check.version, check.chain).SourceGenesisSha256,
		ExportTime: check.at, Refs: evsImportedTestRows(&EvsPin{RefId: world.refId, Version: check.version, Chain: check.chain}),
	})
	if err != nil {
		t.Fatal(err)
	}
	check.site.serve(check.site.moved, imported)
	if left {
		if err := check.leaveAsk(t, device, time.Second); !errors.Is(err, context.Canceled) || evsImportedTestAlarms(device) != 0 {
			t.Fatalf("a read its caller left: %v, %d alarms", err, evsImportedTestAlarms(device))
		}
		check.site.leaveUnanswered(nil)
		device.clock.advance(device.client.settings.AuthPinWaitTimeout)
	}
	if _, _, err := evsTestRead(t, device, world, "a.txt"); !errors.Is(err, ErrGkmAuthAhead) || evsImportedTestAlarms(device) != 0 {
		t.Errorf("within the bound, after a read left %t: %v, %d alarms", left, err, evsImportedTestAlarms(device))
	}
	device.clock.advance(device.client.settings.AuthPinWaitTimeout)
	if _, _, err := evsTestRead(t, device, world, "a.txt"); !errors.Is(err, ErrEvsHeadForked) || evsImportedTestAlarms(device) == 0 {
		t.Errorf("past the bound, after a read left %t: %v, %d alarms", left, err, evsImportedTestAlarms(device))
	}
}

// A ref made after the export falls to its start, so its name serves again in the new store; one the export holds past
// this device's pin stays; and a pin at the export's version with another chain, another history, lowers nothing.
func TestEvsImportLowersARefTheExportDidNotHold(t *testing.T) {
	check := newEvsImportedTestCase(t)
	world := check.world
	device := check.device(t, newEvsTestStore(t))
	later, erasure := evsTestId("a branch made later"), EvsErasureRefId(world.repoId)
	for _, refId := range []Id{later, erasure} {
		if err := device.client.pins.Raise(&EvsPin{RepoId: world.repoId, RefId: refId, Version: 3, Chain: sha256.Sum256(refId[:])}); err != nil {
			t.Fatal(err)
		}
	}
	check.bringBack(t, check.admin)
	if _, _, err := evsTestRead(t, device, world, "a.txt"); err != nil {
		t.Fatal(err)
	}
	for _, refId := range []Id{later, erasure} {
		pin, _, _ := device.client.pins.Pin(world.repoId, refId)
		if pin.Version != 0 || pin.Chain != EvsChainStart(world.repoId, refId) || pin.Loss == nil || pin.Loss.FromVersion != 3 {
			t.Errorf("the pin of a ref the export did not hold: %+v", pin)
		}
	}

	other := newEvsImportedTestCase(t)
	forked := other.device(t, newEvsTestStore(t))
	if err := forked.client.pins.Raise(&EvsPin{RepoId: other.world.repoId, RefId: later, Version: 5, Chain: sha256.Sum256([]byte("mine"))}); err != nil {
		t.Fatal(err)
	}
	other.bringBack(t, other.admin)
	args := evsMovedTestArgs(other.world, other.version, other.chain)
	imported, err := SignEvsImported(other.admin.sign, other.world.repoId, other.world.config.Pin(), &EvsImportedArgs{
		MigrationId: args.MigrationId, SourceGenesisSha256: args.SourceGenesisSha256, ExportTime: other.at,
		Refs: evsImportedTestRows(&EvsPin{RefId: other.world.refId, Version: other.version, Chain: other.chain},
			&EvsPin{RefId: later, Version: 5, Chain: sha256.Sum256([]byte("theirs"))}),
	})
	if err != nil {
		t.Fatal(err)
	}
	other.site.serve(other.site.moved, imported)
	if _, _, err := evsTestRead(t, forked, other.world, "a.txt"); !errors.Is(err, ErrEvsHeadForked) {
		t.Errorf("an import of another history: %v", err)
	}
	if pin, _, _ := forked.client.pins.Pin(other.world.repoId, later); pin.Version != 5 || pin.Loss != nil {
		t.Errorf("an import of another history lowered a pin: %+v", pin)
	}
}

// A stop between the plan and the pins' fall is gone on with by the next read, which still knows what every ref lost.
func TestEvsImportGoesOnAfterAStop(t *testing.T) {
	check := newEvsImportedTestCase(t)
	device := check.device(t, newEvsTestStore(t))
	check.bringBack(t, check.admin)
	stopped := errors.New("stopped")
	aside := evsImportedAside
	defer func() { evsImportedAside = aside }()
	planned := 0
	evsImportedAside = func(ctx context.Context, client *EvsClient, repoId Id, taken *EvsImportTaken) error {
		planned = len(taken.Losses)
		return stopped
	}
	if _, _, err := evsTestRead(t, device, check.world, "a.txt"); !errors.Is(err, stopped) || planned != 1 {
		t.Fatalf("a read stopped with %d losses planned: %v", planned, err)
	}
	if pin, _, _ := device.client.pins.Pin(check.world.repoId, check.world.refId); pin.Version != 4 {
		t.Fatalf("the pin fell to %d before what was lost was kept", pin.Version)
	}
	evsImportedAside = nil
	if got, _, err := evsTestRead(t, device, check.world, "a.txt"); err != nil || string(got) != "a 2" {
		t.Fatalf("the read after the stop: %q %v", got, err)
	}
	imports, err := device.client.pins.Imports(check.world.repoId)
	if err != nil || len(imports) != 1 || !imports[0].Settled || len(imports[0].Losses) != 1 {
		t.Errorf("what is held of the import after a stop: %+v %v", imports, err)
	}
	if evsImportedTestAlarms(device) != 0 {
		t.Error("a stop raised an alarm")
	}
}

// A whole move of the store takes a repo's import along as its driver signed it, so a device that was away since its export
// reads the repo in the store it moved to; a repo with none files none, nor does one whose store is of an older build, which
// says nothing of an import; and a store that refuses the statement gets the repo without it, where any other failure stops
// the move at that step.
func TestEvsImportGoesAlongAWholeMove(t *testing.T) {
	check := newEvsImportedTestCase(t)
	world := check.world
	device := check.device(t, newEvsTestStore(t))
	mover := evsTestReaderThrough(t, world, check.site, newEvsTestStore(t), world.gkm, evsTestId("mover")).client
	moveId := evsTestId("the whole move")
	carry := func(refusal *evsTestRefusal) ([]*protocol.EvsImported, error) {
		t.Helper()
		var stateLock sync.Mutex
		filed := []*protocol.EvsImported{}
		destination := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			body, _ := io.ReadAll(request.Body)
			migrate := &protocol.EvsMigrateRequest{}
			if err := proto.Unmarshal(body, migrate); err != nil || request.Method != http.MethodPost || migrate.GetImported() == nil ||
				request.URL.Path != "/evs/v1/repos/"+evsUrlId(world.repoId)+"/migrate" || request.URL.RawQuery != "migration="+evsUrlId(moveId) {
				t.Errorf("%s %s: %v", request.Method, request.URL, err)
			}
			if refusal != nil {
				evsTestRefuse(writer, refusal)
				return
			}
			stateLock.Lock()
			defer stateLock.Unlock()
			filed = append(filed, migrate.GetImported())
			reply, _ := proto.Marshal(&protocol.EvsPushReply{})
			writer.Write(reply)
		}), newEvsTestStore(t)).client
		err := carryEvsImported(t.Context(), mover, destination.Repo(world.repoId), moveId)
		stateLock.Lock()
		defer stateLock.Unlock()
		return filed, err
	}

	check.bringBack(t, nil)
	if filed, err := carry(nil); err != nil || len(filed) != 0 {
		t.Errorf("a repo that came by no import: %d filed, %v", len(filed), err)
	}
	check.site.leaveUnanswered(func(writer http.ResponseWriter, request *http.Request) {
		// an older build knows no ask for an import, and serves the read alone
		body, _ := io.ReadAll(request.Body)
		read := &protocol.EvsReadRequest{}
		if err := proto.Unmarshal(body, read); err != nil {
			t.Error(err)
		}
		read.Imported = false
		body, _ = proto.Marshal(read)
		request.Body = io.NopCloser(bytes.NewReader(body))
		world.ServeHTTP(writer, request)
	})
	if filed, err := carry(nil); err != nil || len(filed) != 0 {
		t.Errorf("a repo whose store is of an older build: %d filed, %v", len(filed), err)
	}
	check.site.leaveUnanswered(nil)
	check.bringBack(t, check.admin)
	signed := check.site.imported
	filed, err := carry(nil)
	if err != nil || len(filed) != 1 || !proto.Equal(filed[0], signed) {
		t.Fatalf("the import carried: %d filed, %v", len(filed), err)
	}
	refuse := func(status int, code protocol.EvsRefusalCode) error {
		_, err := carry(&evsTestRefusal{status: status, reply: &protocol.EvsRefusalReply{Code: code}})
		return err
	}
	if err := refuse(http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID); err != nil {
		t.Errorf("a store that refuses the statement stops the move: %v", err)
	}
	if err := refuse(http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE); err == nil {
		t.Error("a move goes on past a store that did not take the import, nor refuse it")
	}

	// the store it moved to serves what was carried
	check.site.serve(check.site.moved, filed[0])
	if got, _, err := evsTestRead(t, device, world, "a.txt"); err != nil || string(got) != "a 2" || evsImportedTestAlarms(device) != 0 {
		t.Errorf("a device that was away since the export: %q %v, %d alarms", got, err, evsImportedTestAlarms(device))
	}
}

// An import that lowers a ref's pin after a read took the ref's head and before it has the content of the version that
// head gave: the version is of the history lost, and the file is read again whole, from the pin as it then stands. The
// person was told "evs: read stale" where the content's own round settled the import, and a missing segment, with its
// alarm, where another read had just before. The tries are bounded, and none takes a head below a pin that stands.
func TestEvsImportTakenBeforeAFilesContentReadsTheFileAgain(t *testing.T) {
	for _, c := range []struct{ byAnother, once, rolledBack bool }{{}, {byAnother: true}, {once: true}, {byAnother: true, rolledBack: true}} {
		check := newEvsImportedTestCase(t)
		world := check.world
		// evs answers a path with none of its segments, which the read then asks for in a round of its own
		device := evsTestReaderThrough(t, world, &evsNamedObjectsOnly{t: t, handler: check.site}, newEvsTestStore(t), world.gkm, evsTestId("device"))
		if c.once {
			device.client.settings.ReadStaleRetryCount = 0
		}
		world.push(&evsTestChange{path: "a.txt", content: []byte("a in a segment of the old store"), segment: true})
		segmentId := evsTestVersionlessId(t, world, "a.txt")
		var brought *evsTestWorldSnapshot
		var fetched, rollsBack atomic.Bool
		world.beforeRead = func(read *protocol.EvsReadRequest) {
			if 0 < len(read.GetPaths()) && rollsBack.CompareAndSwap(true, false) {
				world.restore(brought)
			}
			if len(read.GetRanges()) == 0 || !fetched.CompareAndSwap(false, true) {
				return
			}
			check.bringBack(t, check.admin)
			func() {
				world.stateLock.Lock()
				defer world.stateLock.Unlock()
				delete(world.segments, segmentId)
			}()
			if !c.byAnother {
				return
			}
			brought = world.snapshot()
			want := "b 1"
			if c.rolledBack {
				want = "b in the new store"
				world.push(&evsTestChange{path: "b.txt", content: []byte(want)})
			}
			if got, _, err := evsTestRead(t, device, world, "b.txt"); err != nil || string(got) != want {
				t.Errorf("%+v: the other read: %q %v", c, got, err)
			}
			rollsBack.Store(c.rolledBack)
		}
		got, info, err := evsTestRead(t, device, world, "a.txt")
		alarms := evsImportedTestAlarms(device)
		if !fetched.Load() || check.site.asks() == 0 {
			t.Errorf("%+v: the content was fetched in no round of its own, or the import never asked for", c)
		}
		switch {
		case c.rolledBack:
			if !errors.Is(err, ErrEvsHeadForked) || len(got) != 0 || alarms == 0 {
				t.Errorf("%+v: a head below the pin that stands: %q %v, %d alarms", c, got, err, alarms)
			}
		case c.once:
			if !errors.Is(err, ErrEvsReadStale) || len(got) != 0 || alarms != 0 {
				t.Errorf("%+v: with no second try: %q %v, %d alarms", c, got, err, alarms)
			}
		case err != nil || string(got) != "a 2" || info.Version != 2 || info.HeadVersion != check.version || alarms != 0:
			t.Errorf("%+v: the file in the store in use: %q %+v %v, %d alarms", c, got, info, err, alarms)
		}
	}
}

// A file saved while an import lowers the ref's pin, after the save's plan took the ref's head and before it has the
// content of the version it saves over: that version is lost, and the save is planned again on the one the store in use
// has. It was refused as a stale read, with nothing written.
func TestEvsImportTakenBeforeAPlansBaseHasTheWritePlannedAgain(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.countRangesAsked(t)
	writer.seed(t)
	world, client := writer.world, writer.test.client
	path := "notes/own.txt"
	exported, err := writer.write(t, path, []byte("in the export"))
	if err != nil {
		t.Fatal(err)
	}
	export := world.snapshot()
	version, chain := world.head()
	// past what an entry holds inline, so the plan of the next save asks for it in a round of its own
	if _, err := writer.write(t, path, evsReadWorkingSetContent("after the export", 256*1024)); err != nil {
		t.Fatal(err)
	}
	segmentId := evsTestVersionlessId(t, world, path)
	var fetched atomic.Bool
	world.beforeRead = func(read *protocol.EvsReadRequest) {
		if len(read.GetRanges()) == 0 || !fetched.CompareAndSwap(false, true) {
			return
		}
		world.restore(export)
		func() {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			delete(world.segments, segmentId)
		}()
		// as another call of the client settles the import (settleImport)
		pin := &EvsPin{RepoId: world.repoId, RefId: world.refId, Version: version, Chain: chain}
		if err := client.pins.lowerByReseed(pin, evsTestId("migration").Bytes(), writer.test.clock.Now(), 1); err != nil {
			t.Error(err)
		}
		client.forgetRefHead(world.repoId, world.refId, version)
	}
	posted := writer.server.postCount()
	result, err := writer.write(t, path, []byte("saved after the import"))
	// the version after the export's, by the head's next push: one on the version lost would be a version and a push later
	if err != nil || result.PathVersion != exported.PathVersion+1 || result.Version != version+1 || !fetched.Load() {
		t.Fatalf("the save: %+v %v, the content of what it saves over fetched %t", result, err, fetched.Load())
	}
	if got := writer.server.postCount() - posted; got != 1 {
		t.Errorf("%d pushes sent", got)
	}
	if got, info, err := writer.read(t, path); err != nil || string(got) != "saved after the import" || info.Version != result.PathVersion {
		t.Errorf("the file read back: %q %+v %v", got, info, err)
	}
	if alarms := writer.test.alarms(); len(alarms) != 0 {
		t.Errorf("alarms %v", alarms)
	}
}

// A write held to the version its caller read, which an import takes as the write is planned or as its push goes out,
// where the store in use holds another device's version of the file at the same number: a conflict, with nothing written.
// Planned again, the write matched that version by its number and went over content its caller never read.
func TestEvsImportLeavesAHeldWriteNoOtherVersionOfItsNumber(t *testing.T) {
	for _, c := range []struct{ atPush, byBase bool }{{}, {byBase: true}, {atPush: true}, {atPush: true, byBase: true}} {
		writer := newEvsTestWriter(t)
		writer.countRangesAsked(t)
		writer.seed(t)
		world, client := writer.world, writer.test.client
		path := "notes/own.txt"
		if _, err := writer.write(t, path, []byte("in the export")); err != nil {
			t.Fatal(err)
		}
		export := world.snapshot()
		version, chain := world.head()
		// past what an entry holds inline, so a plan over it asks for it in a round of its own
		read, err := writer.write(t, path, evsReadWorkingSetContent("after the export", 256*1024))
		if err != nil {
			t.Fatal(err)
		}
		segmentId := evsTestVersionlessId(t, world, path)
		lost := world.snapshot()
		world.restore(export)
		other, err := writer.otherWriter(t, "phone").write(t, path, []byte("another device's"))
		if err != nil || other.PathVersion != read.PathVersion {
			t.Fatalf("%+v: another device's version: %+v %v, not at %d", c, other, err, read.PathVersion)
		}
		inUse := world.snapshot()
		world.restore(lost)

		var settled atomic.Bool
		settle := func() {
			if !settled.CompareAndSwap(false, true) {
				return
			}
			world.restore(inUse)
			func() {
				world.stateLock.Lock()
				defer world.stateLock.Unlock()
				delete(world.segments, segmentId)
			}()
			// as another call of the client settles the import (settleImport)
			pin := &EvsPin{RepoId: world.repoId, RefId: world.refId, Version: version, Chain: chain}
			if err := client.pins.lowerByReseed(pin, evsTestId("migration").Bytes(), writer.test.clock.Now(), 1); err != nil {
				t.Error(err)
			}
			client.forgetRefHead(world.repoId, world.refId, version)
		}
		if c.atPush {
			writer.server.raceNextPush(settle)
		} else {
			world.beforeRead = func(read *protocol.EvsReadRequest) {
				if len(read.GetRanges()) != 0 {
					settle()
				}
			}
		}
		write := &EvsPathWrite{Path: path, Content: bytes.NewReader([]byte("on the version lost"))}
		if c.byBase {
			write.IfBaseVersion = &read.PathVersion
		} else {
			write.IfVersion = &read.PathVersion
		}
		_, err = writer.repo.WritePaths(t.Context(), &EvsWritePathsArgs{Writes: []*EvsPathWrite{write}})
		if !settled.Load() {
			t.Errorf("%+v: the import never came", c)
		}
		if c.byBase {
			if !errors.Is(err, ErrEvsPathMoved) {
				t.Errorf("%+v: the write: %v", c, err)
			}
		} else {
			evsTestRequirePathConflict(t, err, path)
		}
		if head, _ := world.head(); head != other.Version {
			t.Errorf("%+v: the head is %d, not the other device's %d", c, head, other.Version)
		}
		if got, info, err := writer.read(t, path); err != nil || string(got) != "another device's" || info.Version != other.PathVersion {
			t.Errorf("%+v: the file read back: %q %+v %v", c, got, info, err)
		}
		if alarms := writer.test.alarms(); len(alarms) != 0 {
			t.Errorf("%+v: alarms %v", c, alarms)
		}
	}
}

// A writer whose version of path an import took: the store in use holds another device's version of it at the same number,
// and the writer's client has settled the import, as before a person's or an agent's next act.
func newEvsTestNumberTaken(t *testing.T, path string) (writer *evsTestWriter, taken *EvsWriteResult, other *EvsWriteResult) {
	t.Helper()
	writer = newEvsTestWriter(t)
	writer.seed(t)
	world, client := writer.world, writer.test.client
	if _, err := writer.write(t, path, []byte("in the export")); err != nil {
		t.Fatal(err)
	}
	export := world.snapshot()
	version, chain := world.head()
	taken, err := writer.write(t, path, []byte("the version read"))
	if err != nil {
		t.Fatal(err)
	}
	world.restore(export)
	other, err = writer.otherWriter(t, "phone").write(t, path, []byte("another device's"))
	if err != nil || other.PathVersion != taken.PathVersion || other.PushId == taken.PushId {
		t.Fatalf("another device's version: %+v %v, not beside %+v", other, err, taken)
	}
	// as another call of the client settles the import (settleImport)
	pin := &EvsPin{RepoId: world.repoId, RefId: world.refId, Version: version, Chain: chain}
	if err := client.pins.lowerByReseed(pin, evsTestId("migration").Bytes(), writer.test.clock.Now(), 1); err != nil {
		t.Fatal(err)
	}
	client.forgetRefHead(world.repoId, world.refId, version)
	return writer, taken, other
}

// Requires path to stand as other wrote it, with nothing written after it and no alarm raised.
func (self *evsTestWriter) requireOthers(t *testing.T, path string, other *EvsWriteResult) *EvsFileInfo {
	t.Helper()
	if head, _ := self.world.head(); head != other.Version {
		t.Fatalf("the head is %d, not the other device's %d", head, other.Version)
	}
	got, info, err := self.read(t, path)
	if err != nil || string(got) != "another device's" || info.Version != other.PathVersion || info.PushId != other.PushId {
		t.Fatalf("the file read back: %q %+v %v", got, info, err)
	}
	if alarms := self.test.alarms(); len(alarms) != 0 {
		t.Fatalf("alarms %v", alarms)
	}
	return info
}

// A write begun once an import that took the version its caller read is settled, where the store in use holds another
// device's version of the file at the same number. A caller that names the push it read is answered a conflict, with
// nothing written, and writes on the version there once it has read that. Held by the number alone, the write goes over
// content its caller never read, which is what a caller that names no push still has.
func TestEvsWriteHeldToThePushItsCallerRead(t *testing.T) {
	path := "notes/own.txt"
	writer, taken, other := newEvsTestNumberTaken(t, path)
	ctx := t.Context()
	content := []byte("on the version read")
	hold := func(write *EvsPathWrite) error {
		write.Path, write.Content = path, bytes.NewReader(content)
		_, err := writer.repo.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{write}})
		return err
	}
	evsTestRequirePathConflict(t, hold(&EvsPathWrite{IfVersion: &taken.PathVersion, IfPushId: &taken.PushId}), path)
	if err := hold(&EvsPathWrite{IfBaseVersion: &taken.PathVersion, IfPushId: &taken.PushId}); !errors.Is(err, ErrEvsPathMoved) {
		t.Fatalf("a write on the version read: %v", err)
	}
	save := func(pushId *Id) (*EvsWriteResult, error) {
		return writer.repo.Write(ctx, &EvsWriteArgs{
			Path: path, Content: bytes.NewReader(content), Size: int64(len(content)), IfBaseVersion: &taken.PathVersion, IfPushId: pushId,
		})
	}
	if result, err := save(&taken.PushId); !errors.Is(err, ErrEvsPathMoved) {
		t.Fatalf("a save on the version read: %+v %v", result, err)
	}
	info := writer.requireOthers(t, path, other)
	if result, err := save(&info.PushId); err != nil || result.PathVersion != other.PathVersion+1 {
		t.Fatalf("a save on the version there: %+v %v", result, err)
	}

	writer, taken, other = newEvsTestNumberTaken(t, path)
	if result, err := save(nil); err != nil || result.PathVersion != other.PathVersion+1 {
		t.Fatalf("a save that names no push: %+v %v", result, err)
	}
}

// A read whose answer is judged only once another read settled the import is read again: its head lies below the pin it
// asked at, which fell meanwhile, and is no fork. It alarmed.
func TestEvsImportSettledWhileAReadWasUnderWayRaisesNoAlarm(t *testing.T) {
	check := newEvsImportedTestCase(t)
	world := check.world
	device := check.device(t, newEvsTestStore(t))
	ask, err := device.client.pins.ask(world.repoId, world.refId)
	if err != nil {
		t.Fatal(err)
	}
	check.bringBack(t, check.admin)
	if _, _, err := evsTestRead(t, device, world, "a.txt"); err != nil {
		t.Fatal(err)
	}
	verifier := device.client.verifier
	version, chain := world.head()
	if err := verifier.checkAsked(t.Context(), world.repoId, world.refId, ask, version, chain); !errors.Is(err, ErrEvsReadStale) {
		t.Errorf("a listed head judged at the pin before the import: %v", err)
	}
	if _, err := verifier.VerifyHead(t.Context(), &EvsHeadRead{
		RepoId: world.repoId, RefId: world.refId, Head: world.headSummaryNow(), FromVersion: ask.pin.Version, FromChain: ask.pin.Chain, ask: ask,
	}); !errors.Is(err, ErrEvsReadStale) {
		t.Errorf("a head read at the pin before the import: %v", err)
	}
	if alarms := evsImportedTestAlarms(device); alarms != 0 {
		t.Errorf("%d alarms", alarms)
	}
}
