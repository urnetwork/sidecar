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

// The state once nothing is being done and is holds for it.
func (self *testRestoreDaemon) until(what string, is func(reply *sidecar.DaemonStorageRestoreReply) bool) *sidecar.DaemonStorageRestoreReply {
	self.t.Helper()
	var last *sidecar.DaemonStorageRestoreReply
	self.island.until(what, func() bool {
		reply, _, err := self.call(sidecar.DaemonMethodStorageRestoreState, &sidecar.DaemonStorageStatusParams{})
		if err != nil {
			self.t.Fatal(err)
		}
		last = reply
		return reply.Act == "" && is(reply)
	})
	return last
}

func (self *testRestoreDaemon) untilState(state string) *sidecar.DaemonStorageRestoreReply {
	self.t.Helper()
	return self.until("the restore is "+state, func(reply *sidecar.DaemonStorageRestoreReply) bool { return reply.State == state })
}

// Begins an act and answers the state after it: a refusal, or one the store was read for.
func (self *testRestoreDaemon) act(name string, params any) *sidecar.DaemonStorageRestoreReply {
	self.t.Helper()
	_, sent, err := self.call(name, params)
	if err != nil {
		self.t.Fatalf("%s: %v", name, err)
	}
	if _, worded := params.(*sidecar.DaemonStorageRestoreParams); worded && len(bytes.Trim(sent, "\x00")) != 0 {
		self.t.Errorf("%s leaves the words in its request", name)
	}
	return self.until(name+" ended", func(reply *sidecar.DaemonStorageRestoreReply) bool {
		return reply.Error != "" || reply.State != sidecar.DaemonStorageRestoreUnknown
	})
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
	defer passTestTime(ctx, net)()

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
	lostDaemon.untilState(sidecar.DaemonStorageRestoreReady)
	if err := lost.running.StartNetwork(ctx, sidecar.SidecarActConfirmed, func(context.Context) (*sidecar.SidecarAuthClientResult, error) {
		return nil, errors.New("a store's holder starts the network on the client it has")
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := lost.running.ConfigFollower().WaitStanding(ctx); err != nil {
		t.Fatal(err)
	}
	lostDaemon.untilState(sidecar.DaemonStorageRestoreNone)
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
	if reply := lostDaemon.act(sidecar.DaemonMethodStorageRestoreCheck, &sidecar.DaemonStorageFolderParams{Dir: dir}); reply.Error != "" || reply.Export == nil {
		t.Fatalf("the check on the lost computer: %+v", reply)
	} else if refused := lostDaemon.act(sidecar.DaemonMethodStorageRestoreBegin, &sidecar.DaemonStorageRestoreParams{ExportId: &reply.Export.ExportId, Words: words}); refused.Error != sidecar.DaemonStorageRestoreErrorKnown {
		t.Fatalf("a restore over the storage in use: %+v", refused)
	}
	lostId := lost.running.Identity().SidecarId
	lost.instance.Close()

	alone := newTestIsland(t, ctx, net, networkId, "alone")
	daemon := newTestRestoreDaemon(t, alone)
	daemon.untilState(sidecar.DaemonStorageRestoreReady)
	if reply := daemon.act(sidecar.DaemonMethodStorageRestoreCheck, &sidecar.DaemonStorageFolderParams{Dir: t.TempDir()}); reply.Error != sidecar.DaemonStorageRestoreErrorFiles || reply.Export != nil {
		t.Fatalf("an empty folder: %+v", reply)
	}
	stranger := sidecar.NewId()
	if reply := daemon.act(sidecar.DaemonMethodStorageRestoreBegin, &sidecar.DaemonStorageRestoreParams{ExportId: &stranger, Words: words}); reply.Error != sidecar.DaemonStorageRestoreErrorUnchecked {
		t.Fatalf("an export that nobody checked: %+v", reply)
	}
	checked := daemon.act(sidecar.DaemonMethodStorageRestoreCheck, &sidecar.DaemonStorageFolderParams{Dir: dir})
	export := checked.Export
	if checked.Error != "" || export == nil || export.MemberCount != 1 || !export.HasCode || len(export.Devices) != 1 || export.Devices[0].SidecarId != lostId {
		t.Fatalf("what the person is shown: %+v, %+v", checked, export)
	}
	if waits := time.UnixMilli(export.AdmitsAtMs).Sub(net.Clock().Now()); waits < 71*time.Hour || 73*time.Hour < waits || export.LapsesAtMs <= export.AdmitsAtMs {
		t.Fatalf("the wait that the person is told: %s", waits)
	}
	if reply := daemon.act(sidecar.DaemonMethodStorageRestoreBegin, &sidecar.DaemonStorageRestoreParams{ExportId: &stranger, Words: words}); reply.Error != sidecar.DaemonStorageRestoreErrorUnchecked || reply.Export == nil {
		t.Fatalf("another export than the one that was shown: %+v", reply)
	}
	if _, _, err := daemon.call(sidecar.DaemonMethodStorageRestoreBegin, &sidecar.DaemonStorageRestoreParams{ExportId: &export.ExportId, Words: []byte("no recovery code")}); err == nil {
		t.Fatal("words that are no recovery code began a restore")
	}
	if reply := daemon.act(sidecar.DaemonMethodStorageRestoreBegin, &sidecar.DaemonStorageRestoreParams{ExportId: &export.ExportId, Words: newWords()}); reply.Error != sidecar.DaemonStorageRestoreErrorWordsOther || reply.State != sidecar.DaemonStorageRestoreReady {
		t.Fatalf("another person's words: %+v", reply)
	}
	begun := daemon.act(sidecar.DaemonMethodStorageRestoreBegin, &sidecar.DaemonStorageRestoreParams{ExportId: &export.ExportId, Words: words})
	if begun.Error != "" || begun.Export != nil {
		t.Fatalf("the restore: %+v", begun)
	}
	waiting := daemon.untilState(sidecar.DaemonStorageRestoreWaiting)
	if waiting.AdmitsAtMs <= net.Clock().Now().UnixMilli() || waiting.LapsesAtMs <= waiting.AdmitsAtMs {
		t.Fatalf("while it waits: %+v", waiting)
	}

	if err := alone.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	alone.open()
	daemon.untilState(sidecar.DaemonStorageRestoreWaiting)
	net.Clock().Advance(73 * time.Hour)
	daemon.untilState(sidecar.DaemonStorageRestoreAdmitted)
	if reply := daemon.act(sidecar.DaemonMethodStorageRestoreGoOn, &sidecar.DaemonStorageRestoreParams{Words: newWords()}); reply.Error == "" || reply.State != sidecar.DaemonStorageRestoreAdmitted {
		t.Fatalf("another person's words after the wait: %+v", reply)
	}
	if reply := daemon.act(sidecar.DaemonMethodStorageRestoreGoOn, &sidecar.DaemonStorageRestoreParams{Words: words}); reply.Error != "" {
		t.Fatalf("the words after the wait: %+v", reply)
	}
	daemon.untilState(sidecar.DaemonStorageRestoreNone)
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
