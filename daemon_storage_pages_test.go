//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !sidecar_page

// The pages' methods (daemon_storage_pages.go): which are an act that a person confirms, what of a call's params is refused before
// anything is done, and how long the daemon stays up for a yes.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"
)

func daemonStoragePageMethodsByName(daemon *Daemon) map[string]*DaemonMethod {
	methods := map[string]*DaemonMethod{}
	for _, method := range DaemonStoragePageMethods(daemon) {
		methods[method.Name] = method
	}
	return methods
}

func TestTheStoragePagesActsAreAPersons(t *testing.T) {
	daemon, ran := newDispatchTestDaemon(t), 0
	acts := map[string]bool{
		DaemonMethodStorageJoinPage: false, DaemonMethodStorageBringBackPage: false, DaemonMethodStorageCopiesPage: false,
		DaemonMethodStorageJoinAct: true, DaemonMethodStorageBringBackAct: true, DaemonMethodStorageCopiesAct: true,
		DaemonMethodStorageCopiesBegin: true, DaemonMethodStorageCopiesFinish: true,
	}
	methods := DaemonStoragePageMethods(daemon)
	if len(methods) != len(acts) {
		t.Fatalf("%d methods", len(methods))
	}
	for _, method := range methods {
		if confirm, known := acts[method.Name]; !known || method.Confirm != confirm || !method.Network || method.Long != (method.Name == DaemonMethodStorageBringBackAct) {
			t.Errorf("%s: %+v", method.Name, method)
		}
		method.Handler = func(ctx context.Context, call *DaemonCall) (any, error) { ran += 1; return nil, nil }
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	id := 0
	for name, act := range acts {
		for mode, confirmed := range map[string]string{DaemonModeControl: "", DaemonModeHook: `,"ur_confirmed":true`, DaemonModeMcp: `,"ur_confirmed":true`} {
			if !act {
				continue
			}
			id += 1
			response := dispatchTest(daemon, mode, `{"jsonrpc":"2.0","id":`+strconv.Itoa(id)+`,"method":"`+name+`","params":{}`+confirmed+`}`)
			if response.Error == nil || response.Error.Code != DaemonRpcConfirmationRequired {
				t.Errorf("%s from %s: %+v", name, mode, response)
			}
		}
	}
	if ran != 0 {
		t.Fatalf("%d refused acts reached a handler", ran)
	}
}

// What names no act, no device or no folder of this computer's is refused before anything happens, and the 12 words are gone from the
// call whatever came of it.
func TestTheStoragePagesParams(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	sidecar, methods := newTestStorageSidecar(t, instance, NewId()), daemonStoragePageMethodsByName(newDispatchTestDaemon(t))
	device := NewId()
	for _, c := range []struct {
		method string
		params any
	}{
		{method: DaemonMethodStorageCopiesAct, params: map[string]any{"act": StorageCopiesActAdd}},
		{method: DaemonMethodStorageCopiesAct, params: map[string]any{"act": "something else", "sidecar_id": device}},
		{method: DaemonMethodStorageCopiesBegin, params: map[string]any{"sidecar_id": device}},
		{method: DaemonMethodStorageBringBackAct, params: map[string]any{"act": StorageBringBackActCheck}},
		{method: DaemonMethodStorageBringBackAct, params: map[string]any{"act": StorageBringBackActCheck, "dir": "here"}},
		{method: DaemonMethodStorageBringBackAct, params: map[string]any{"act": StorageBringBackActBring, "dir": t.TempDir()}},
		{method: DaemonMethodStorageJoinAct, params: map[string]any{"act": StorageJoinActSeen, "unknown": 1}},
	} {
		if result, err := callDaemonStorageMigrate(t, methods[c.method], sidecar, c.params, true); err == nil {
			t.Errorf("%s %v: %+v", c.method, c.params, result)
		}
	}
	raw, err := json.Marshal(map[string]any{"act": StorageBringBackActOpen, "words": []string{"made", "up", "words"}})
	if err != nil {
		t.Fatal(err)
	}
	call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: raw, Sidecar: sidecar, NetworkId: testNetworkId, Confirmed: true}
	_, _ = methods[DaemonMethodStorageBringBackAct].Handler(t.Context(), call)
	if len(bytes.Trim(raw, "\x00")) != 0 {
		t.Error("the words stayed in the call")
	}
}

// A refusal is an answer that the page shows, and a prompt that gave no evidence says that nothing was signed. Any other error is
// the call's.
func TestHowAStoragePagesActEnds(t *testing.T) {
	if reply, err := daemonStoragePageReply(nil); err != nil || reply.Refusal != nil {
		t.Errorf("done: %+v, %v", reply, err)
	}
	if reply, err := daemonStoragePageReply(errStorageCopyNone); err != nil || reply.Refusal == nil || reply.Refusal.Message != errStorageCopyNone.Message {
		t.Errorf("a refusal: %+v, %v", reply, err)
	}
	if reply, err := daemonStoragePageReply(ErrSidecarActPresence); err != nil || reply.Refusal == nil || reply.Refusal.Code != StorageRefusalNotUnlocked {
		t.Errorf("no evidence: %+v, %v", reply, err)
	}
	if reply, err := daemonStoragePageReply(errors.New("something else")); err == nil {
		t.Errorf("an error: %+v", reply)
	}
}

// The daemon stays up for a yes that isn't done, and not for a page that waits for the person.
func TestTheDaemonStaysUpForAYes(t *testing.T) {
	take := newStorageTakeTestCopy(t, false)
	sidecar := take.device.sidecar
	if sidecar.storagePagesOpen() {
		t.Error("nothing is under way")
	}
	ask := take.ask()
	for stage, open := range map[string]bool{
		storageDriveAsked: true, storageDriveRemove: true, storageDriveSign: true, storageDriveWaits: false, storageDriveDone: false,
	} {
		if err := sidecar.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
			record.Drive = &storageTakeDrive{CopyId: take.keeper.sidecarId, Ask: ask, Stage: stage, AtMs: time.Now().UnixMilli()}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if sidecar.storagePagesOpen() != open {
			t.Errorf("%s: open %t", stage, !open)
		}
	}
}
