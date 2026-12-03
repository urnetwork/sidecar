//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's half of the apps' listeners (LSTN-M13-14): listeners.view answers what a local Sidecar's List does, and
// listeners.prompt raises listeners:publish's request as a local Sidecar does, so a desktop app's remote backend reads
// what a phone's local one reads.

package sidecar_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/urnetwork/sidecar"
)

// listeners.view's answer is the component's AppList, byte for byte as the app reads it, and listeners.prompt's the
// component's request at its moment, once; neither is a Confirm method, and an unknown moment is refused.
func TestDaemonListenersViewAndPromptAnswerAsTheApp(t *testing.T) {
	world := newTestListenersViewWorld(t)
	acks := &testListenersAppAcks{verdict: testListenersAppVerdict(2, 0)}
	component := testListenersAppComponent(t, acks, testListenersAppStore(t), world)
	methods := map[string]*sidecar.DaemonMethod{}
	for _, method := range sidecar.NewDaemonListeners(&sidecar.DaemonListenersArgs{
		Component:       func(call *sidecar.DaemonCall) (*sidecar.ListenersComponent, error) { return component, nil },
		HarnessAncestor: func(ctx context.Context, call *sidecar.DaemonCall) bool { return false },
	}).Methods() {
		methods[method.Name] = method
	}
	for _, name := range []string{sidecar.DaemonMethodListenersView, sidecar.DaemonMethodListenersPrompt} {
		if method := methods[name]; method == nil || method.Confirm || !method.Network {
			t.Fatalf("%s: %+v", name, method)
		}
	}
	world.files.write(world.laptop.SidecarId, world.laptop.SidecarId, world.file(world.laptop, world.clock.Now(), 0, testListenersViewSocket(5432, "postgres")))
	for _, includeOwnView := range []bool{false, true} {
		reply, err := testListenersDaemonCall(t, methods[sidecar.DaemonMethodListenersView], &sidecar.DaemonListenersViewParams{IncludeOwnView: includeOwnView}, false, "")
		if err != nil {
			t.Fatal(err)
		}
		local, err := component.AppList(context.Background(), &sidecar.ListenersAppListOptions{IncludeOwnView: includeOwnView})
		if err != nil {
			t.Fatal(err)
		}
		daemonJson, _ := json.Marshal(reply)
		localJson, _ := json.Marshal(local)
		if string(daemonJson) != string(localJson) {
			t.Fatalf("the daemon answered %s where the component answers %s", daemonJson, localJson)
		}
	}

	prompt := methods[sidecar.DaemonMethodListenersPrompt]
	reply, err := testListenersDaemonCall(t, prompt, &sidecar.DaemonListenersPromptParams{Moment: string(sidecar.ListenersPromptOpen)}, false, "")
	if err != nil {
		t.Fatal(err)
	}
	if request := reply.(*sidecar.DaemonListenersPromptReply).UiRequest; request == nil || request.DisclosureVersion != 2 ||
		request.DisclosureId != sidecar.ListenersDisclosureId {
		t.Fatalf("the first open's request: %+v", reply)
	}
	again, err := testListenersDaemonCall(t, prompt, &sidecar.DaemonListenersPromptParams{Moment: string(sidecar.ListenersPromptOpen)}, false, "")
	if err != nil || again.(*sidecar.DaemonListenersPromptReply).UiRequest != nil {
		t.Fatalf("a second open: %+v, %v", again, err)
	}
	if data, _ := json.Marshal(again); string(data) != "{}" {
		t.Fatalf("no request is an empty reply: %s", data)
	}
	if _, err := testListenersDaemonCall(t, prompt, &sidecar.DaemonListenersPromptParams{Moment: "later"}, false, ""); err == nil {
		t.Fatal("an unknown moment was taken")
	}
}
