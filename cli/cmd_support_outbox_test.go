package main

// support.resend and support.discard (cmd_support_conversation.go; AN-41): the apps' acts on a message not sent, each a
// Confirm method of the selected network and the person's alone, refused to a caller the daemon cannot name or one
// under a harness; resend answers send's reply, the release's switch off among its refusals; discard answers the core's
// refusal of a message the outbox does not hold. Synthetic values only.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestUrSupportResendAndDiscardAreThePersonsConfirmedActs(t *testing.T) {
	world := newTestUrSupportFollowWorld(t, 1)
	running := world.host(world.networks[0], nil)
	// Discard takes the support writer's store scope, which a follow under way holds: the follower stands first
	world.standing(running, world.networks[0])
	methods := map[string]*sidecar.DaemonMethod{}
	for _, method := range urDaemonMethods("default", &testUrDaemonTarget{}, osKeyStoreKeyFile, nil) {
		methods[method.Name] = method
	}
	params := json.RawMessage(`{"client_ref":"` + strings.Repeat("05", 16) + `"}`)
	for _, name := range []string{urMethodSupportResend, urMethodSupportDiscard} {
		method := methods[name]
		if method == nil || !method.Network || !method.Confirm {
			t.Fatalf("%s registration = %+v", name, method)
		}
		// no hello names the caller, read as under a harness
		if _, err := method.Handler(world.ctx, &sidecar.DaemonCall{Sidecar: running, Params: params}); !errors.Is(err, errUrSupportPersonOnly) {
			t.Fatalf("%s from an unnamed caller: %v", name, err)
		}
	}
	person := &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: int64(os.Getpid())}
	answer, err := methods[urMethodSupportResend].Handler(world.ctx, &sidecar.DaemonCall{Sidecar: running, Hello: person, Params: params})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(answer)
	want := `{"refusal":"release_off","detail":"support is not available in this release: reach support through the app's form",` +
		`"refused":{"code":"release_off","reason":"release_off"}}`
	if err != nil || string(encoded) != want {
		t.Fatalf("support.resend with the switch off answered %s, %v", encoded, err)
	}
	if _, err := methods[urMethodSupportDiscard].Handler(world.ctx, &sidecar.DaemonCall{Sidecar: running, Hello: person, Params: params}); sidecar.SupportRefusalOf(err) != sidecar.SupportRefusalNotFound {
		t.Fatalf("support.discard of a message the outbox does not hold: %v", err)
	}
}

// support.logs with an item's entry answers the bundle a follow-up on it would carry, from the selected network's
// support client and its ring, with the manifest beside the document (AN-42); an entry no item can have is refused.
func TestUrSupportLogsAnswersAFollowUpsBundle(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	world := sidecartest.NewNet(ctx, nil)
	t.Cleanup(world.Close)
	settings := sidecar.DefaultSupportSettings()
	log, err := sidecar.OpenSupportLog(&sidecar.SupportLogArgs{Directory: t.TempDir(), Settings: settings, Clock: world.Clock()})
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	log.Event(sidecar.SupportLogCodeAppStarted, sidecar.SupportLogFieldRelease("99.88.40"))
	network := sidecar.Id{0x44}
	deviceSettings := testUrSupportScopeSettings(sidecar.DefaultSidecarSettings())
	deviceSettings.UserRoot = "support.example"
	deviceSettings.SupportLog = log
	device, err := world.AddSidecarIn("99.88.40", network, deviceSettings)
	if err != nil {
		t.Fatal(err)
	}
	daemon := newTestUrHostingDaemon(t)
	if err := daemon.AddSidecar(network, device.Sidecar()); err != nil {
		t.Fatal(err)
	}
	methods := urSupportMethods(daemon, log, settings, world.Clock())
	index := slices.IndexFunc(methods, func(method *sidecar.DaemonMethod) bool { return method.Name == urMethodSupportLogs })
	read := func(params urSupportLogsParams) (any, error) {
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		return methods[index].Handler(ctx, &sidecar.DaemonCall{
			Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: int64(os.Getpid())}, Params: encoded,
		})
	}
	answer, err := read(urSupportLogsParams{Network: network.String(), Entry: "100171"})
	reply, ok := answer.(*urSupportLogsReply)
	if err != nil || !ok || reply.Manifest == nil || reply.Document == nil || reply.Document.Format != sidecar.SupportLogBundleFormat ||
		reply.Manifest.Events != len(reply.Document.Events) || reply.Manifest.Events == 0 {
		t.Fatalf("support.logs of a follow-up answered %+v, %v", answer, err)
	}
	if _, err := read(urSupportLogsParams{Network: network.String(), Entry: "not an entry"}); sidecar.SupportRefusalOf(err) != sidecar.SupportRefusalNotFound {
		t.Fatalf("support.logs of no item's entry: %v", err)
	}
}
