//go:build !js && !ios && !android && !sdk_mobile_bind

package storageengines

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The daemon's restore methods over one device's store.
type testRestoreDaemon struct {
	t       *testing.T
	island  *testIsland
	methods map[string]*sidecar.DaemonMethod
}

func newTestRestoreDaemon(t *testing.T, island *testIsland) *testRestoreDaemon {
	self := &testRestoreDaemon{t: t, island: island, methods: map[string]*sidecar.DaemonMethod{}}
	for _, method := range sidecar.DaemonStorageRestoreMethods(&sidecar.Daemon{}) {
		self.methods[method.Name] = method
	}
	return self
}

// Calls name as the person confirmed it, and answers the reply and the params' bytes after the call.
func (self *testRestoreDaemon) call(name string, params any) (*sidecar.DaemonStorageRestoreReply, []byte, error) {
	self.t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		self.t.Fatal(err)
	}
	method := self.methods[name]
	answer, err := method.Handler(self.island.ctx, &sidecar.DaemonCall{
		Params: encoded, NetworkId: self.island.networkId, Sidecar: self.island.running, Confirmed: method.Confirm,
	})
	reply, _ := answer.(*sidecar.DaemonStorageRestoreReply)
	return reply, encoded, err
}

// The status once nothing runs and is holds for it.
func (self *testRestoreDaemon) until(what string, is func(status *sidecar.DaemonStorageRestoreStatus) bool) *sidecar.DaemonStorageRestoreStatus {
	self.t.Helper()
	var last *sidecar.DaemonStorageRestoreStatus
	self.island.until(what, func() bool {
		reply, _, err := self.call(sidecar.DaemonMethodStorageRestoreStatus, &sidecar.DaemonStorageRestoreParams{})
		if err != nil {
			self.t.Fatal(err)
		}
		last = reply.Restore
		return last.Act == "" && is(last)
	})
	return last
}

func (self *testRestoreDaemon) untilReady() {
	self.t.Helper()
	self.until("an export may be restored", func(status *sidecar.DaemonStorageRestoreStatus) bool {
		return status.Phase == sidecar.StorageRestoreAloneReady
	})
}

func (self *testRestoreDaemon) untilInUse() {
	self.t.Helper()
	self.until("the storage is in use", func(status *sidecar.DaemonStorageRestoreStatus) bool {
		return status.Phase == sidecar.StorageRestoreAloneNone && status.InUse
	})
}

// Starts an act and answers the status after it, or the code it was refused with.
func (self *testRestoreDaemon) act(name string, params any) (*sidecar.DaemonStorageRestoreStatus, string) {
	self.t.Helper()
	reply, sent, err := self.call(name, params)
	if err != nil {
		self.t.Fatalf("%s: %v", name, err)
	}
	if _, worded := params.(*sidecar.DaemonStorageRestoreWordsParams); worded && len(bytes.Trim(sent, "\x00")) != 0 {
		self.t.Errorf("%s leaves the words in its request", name)
	}
	if reply.Refusal != nil {
		return reply.Restore, reply.Refusal.Code
	}
	return self.until(name+" ended", func(status *sidecar.DaemonStorageRestoreStatus) bool {
		return status.Phase != sidecar.StorageRestoreAloneNone || status.InUse
	}), ""
}

// A person with an export and the 12 words, whose new computer is a ur: each step by the daemon's methods as
// ur storage restore calls them, with what each refuses, from the empty store to the content of the lost one.
func TestTheDaemonRestoresAnExportByTheWordsAlone(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	defer net.Close()
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	networkId := sidecar.NewId()
	api.SetPersonalOwner(networkId, sidecar.NewId())
	stopTime := passTestTimeAt(ctx, net, restoreTestSecond)
	defer func() { stopTime() }()

	newWords := func() []byte {
		t.Helper()
		code, err := sidecar.NewRecoveryCode(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		defer code.Erase()
		words, err := code.Words()
		if err != nil {
			t.Fatal(err)
		}
		return []byte(strings.Join(words, " "))
	}
	lost := newTestIsland(t, ctx, net, networkId, "lost")
	lostDaemon := newTestRestoreDaemon(t, lost)
	lostDaemon.untilReady()
	if err := lost.running.StartNetwork(ctx, sidecar.SidecarActConfirmed, func(context.Context) (*sidecar.SidecarAuthClientResult, error) {
		return nil, errors.New("a store's holder starts the network on the client it has")
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := lost.running.ConfigFollower().WaitStanding(ctx); err != nil {
		t.Fatal(err)
	}
	lostDaemon.untilInUse()
	words := newWords()
	code, err := sidecar.ParseRecoveryCode(string(words))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lost.running.BindRecoveryCode(ctx, code, false, sidecar.SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	created, err := lost.evs().CreateRepo(ctx, &sidecar.EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("written on the computer that is lost")
	if _, err := lost.evs().Repo(created.RepoId()).Write(ctx, &sidecar.EvsWriteArgs{Path: "note.txt", Content: bytes.NewReader(content), Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	folder, err := sidecar.NewStorageDirFolder(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lost.running.StorageExport(ctx, folder, nil); err != nil {
		t.Fatal(err)
	}
	// the device that made the export holds the storage, and another restores nothing over it
	start := sidecar.DaemonMethodStorageRestoreStart
	if checked, _ := lostDaemon.act(sidecar.DaemonMethodStorageRestoreCheck, &sidecar.DaemonStorageFolderParams{Dir: dir}); checked.Reason != "" || checked.Export == nil {
		t.Fatalf("the check on the lost computer: %+v", checked)
	} else if refused, _ := lostDaemon.act(start, &sidecar.DaemonStorageRestoreWordsParams{ExportId: &checked.Export.ExportId, Words: words}); refused.Reason != sidecar.StorageRestoreAloneReasonKnown {
		t.Fatalf("a restore over the storage in use: %+v", refused)
	}
	lostId := lost.running.Identity().SidecarId
	lost.instance.Close()

	alone := newTestIsland(t, ctx, net, networkId, "alone")
	daemon := newTestRestoreDaemon(t, alone)
	daemon.untilReady()
	if status, _ := daemon.act(sidecar.DaemonMethodStorageRestoreCheck, &sidecar.DaemonStorageFolderParams{Dir: t.TempDir()}); status.Reason != sidecar.StorageRestoreAloneReasonFiles || status.Export != nil {
		t.Fatalf("an empty folder: %+v", status)
	}
	stranger := sidecar.NewId()
	if _, refusal := daemon.act(start, &sidecar.DaemonStorageRestoreWordsParams{ExportId: &stranger, Words: words}); refusal != sidecar.DaemonStorageRestoreUnchecked {
		t.Fatalf("an export that nobody checked: %q", refusal)
	}
	checked, _ := daemon.act(sidecar.DaemonMethodStorageRestoreCheck, &sidecar.DaemonStorageFolderParams{Dir: dir})
	export := checked.Export
	if checked.Reason != "" || export == nil || export.MemberCount != 1 || !export.HasCode || len(export.Devices) != 1 || export.Devices[0].SidecarId != lostId {
		t.Fatalf("what the person is shown: %+v, %+v", checked, export)
	}
	if waits := time.UnixMilli(export.AdmitsAtMs).Sub(net.Clock().Now()); waits < 71*time.Hour || 73*time.Hour < waits || export.LapsesAtMs <= export.AdmitsAtMs {
		t.Fatalf("the wait that the person is told: %s", waits)
	}
	if status, refusal := daemon.act(start, &sidecar.DaemonStorageRestoreWordsParams{ExportId: &stranger, Words: words}); refusal != sidecar.DaemonStorageRestoreUnchecked || status.Export == nil {
		t.Fatalf("another export than the one that was shown: %q, %+v", refusal, status)
	}
	if _, _, err := daemon.call(start, &sidecar.DaemonStorageRestoreWordsParams{ExportId: &export.ExportId, Words: []byte("no recovery code")}); err == nil {
		t.Fatal("words that are no recovery code began a restore")
	}
	if _, _, err := daemon.call(start, &sidecar.DaemonStorageRestoreWordsParams{Words: words}); err == nil {
		t.Fatal("a restore began that names no export")
	}
	if status, _ := daemon.act(start, &sidecar.DaemonStorageRestoreWordsParams{ExportId: &export.ExportId, Words: newWords()}); status.Reason != sidecar.StorageRestoreAloneReasonWordsOther || status.Phase != sidecar.StorageRestoreAloneReady {
		t.Fatalf("another person's words: %+v", status)
	}
	begun, refusal := daemon.act(start, &sidecar.DaemonStorageRestoreWordsParams{ExportId: &export.ExportId, Words: words})
	if refusal != "" || begun.Reason != "" || begun.Export != nil {
		t.Fatalf("the restore: %q, %+v", refusal, begun)
	}
	waits := func(status *sidecar.DaemonStorageRestoreStatus) bool {
		return status.Phase == sidecar.StorageRestoreAloneLocked && !status.Admitted && !status.Lapsed && status.AdmitsAtMs != 0
	}
	waiting := daemon.until("the restored storage waits", waits)
	if waiting.AdmitsAtMs <= net.Clock().Now().UnixMilli() || waiting.LapsesAtMs <= waiting.AdmitsAtMs {
		t.Fatalf("while it waits: %+v", waiting)
	}

	if err := alone.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	alone.open()
	daemon.until("it still waits after a restart", waits)
	stopTime()
	net.Clock().AdvanceTo(time.UnixMilli(waiting.AdmitsAtMs))
	stopTime = passTestTimeAt(ctx, net, restoreTestSecond)
	daemon.until("this computer is let in", func(status *sidecar.DaemonStorageRestoreStatus) bool { return status.Admitted })
	goOn := sidecar.DaemonMethodStorageRestoreContinue
	if status, refusal := daemon.act(goOn, &sidecar.DaemonStorageRestoreWordsParams{Words: newWords()}); refusal == "" || !status.Admitted {
		t.Fatalf("another person's words after the wait: %q, %+v", refusal, status)
	}
	if status, refusal := daemon.act(goOn, &sidecar.DaemonStorageRestoreWordsParams{Words: words}); refusal != "" {
		t.Fatalf("the words after the wait: %q, %+v", refusal, status)
	}
	daemon.untilInUse()
	client, err := alone.running.ConfigFollower().WaitStanding(ctx)
	if err != nil {
		t.Fatal(err)
	}
	alone.until("the lost computer is removed", func() bool {
		admission := client.Authority().Admission(lostId)
		return admission != nil && admission.Row.GetRevokedAt() != 0
	})
	var held bytes.Buffer
	if _, err := alone.evs().Repo(created.RepoId()).ReadHead(ctx, &sidecar.EvsReadArgs{Path: "note.txt", Fresh: true}, &held); err != nil || !bytes.Equal(held.Bytes(), content) {
		t.Fatalf("the note on the new computer: %q, %v", held.Bytes(), err)
	}
}
