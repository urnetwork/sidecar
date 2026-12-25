//go:build !ios_extension && !sidecar_http && !js

// A Start of a stopped import with a launch source that cannot prove the person's word (DESIGN-COMPUTE §43.7), and what
// the signed policy must say of a room image before an import is offered on it.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A launch host whose approved start leaves the enclave's next incarnation running.
type testImportStartHost struct {
	*testEnclaveLaunch
	declined error
	started  func()
}

// The decision, declined where the test says so.
func (self *testImportStartHost) Decide(ctx context.Context, canonical []byte) (*bridge.Signed, error) {
	decision, err := self.testEnclaveLaunch.Decide(ctx, canonical)
	return decision, errors.Join(err, self.declined)
}

// Starts the enclave, and then does what the test has follow it.
func (self *testImportStartHost) Run(ctx context.Context, review EnclaveLaunchReview, canonical []byte, effectKey []byte) ([]byte, error) {
	ref, err := self.testEnclaveLaunch.Run(ctx, review, canonical, effectKey)
	if err == nil {
		self.started()
	}
	return ref, err
}

// Without a proof of the person's word a Start asks kind 19 for exactly the next incarnation. Their no starts nothing, and
// their yes answers the incarnation that runs.
func TestEnclaveLauncherStartApproved(t *testing.T) {
	test := newTestEnclaveLaunch(t, false)
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	file.Provider, file.Label = EnclaveProviderCathedral, ""
	first, second := testConfigId("import start 1"), testConfigId("import start 2")
	file.Incarnations[0].SidecarId = &first
	put := func() {
		t.Helper()
		data, err := MarshalEnclaveSettingsFile(file, DefaultEnclaveSettings())
		if err != nil {
			t.Fatal(err)
		}
		test.vault.put(EnclaveSettingsPath(file.EnclaveId), test.net.sponsorDevice.sidecarId, data)
	}
	test.vault.save(t, test.net.sponsorDevice.sidecarId, file.EnclaveId, file.Name)
	put()
	stopped := EnclaveLifecycleTarget{EnclaveId: file.EnclaveId, SidecarId: first, Incarnation: file.Incarnations[0].Incarnation}
	test.quote.StoppedIncarnation = stopped.Incarnation
	declined := errors.New("the person said no")
	host := &testImportStartHost{testEnclaveLaunch: test, declined: declined, started: func() {
		_, args := testEnclaveBootstrap(t)
		args.Incarnation = stopped.Incarnation + 1
		bootstrap, err := NewEnclaveBootstrap(args, DefaultEnclaveFormatSettings())
		if err != nil {
			t.Fatal(err)
		}
		next := *file.Incarnations[0]
		next.Incarnation, next.EffectKey, next.Bootstrap, next.SidecarId = args.Incarnation, "create-2", bootstrap, &second
		file.Incarnations = append(file.Incarnations, &next)
		put()
	}}
	test.launch.host = host
	if _, err := test.launch.startApproved(t.Context(), test.launch.store, stopped); !errors.Is(err, declined) || test.done != nil || test.request == nil {
		t.Fatal("a declined start", err, test.done)
	}
	other := stopped
	other.Incarnation += 1
	test.request = nil
	if _, err := test.launch.startApproved(t.Context(), test.launch.store, other); err == nil || test.request != nil {
		t.Fatal("a start of another incarnation asked", err)
	}
	host.declined = nil
	next, err := test.launch.startApproved(t.Context(), test.launch.store, stopped)
	if err != nil || next != (EnclaveLifecycleTarget{EnclaveId: file.EnclaveId, SidecarId: second, Incarnation: stopped.Incarnation + 1}) {
		t.Fatal(next, err)
	}
	stored, err := ParseStoredCanonicalAction(test.request)
	if err != nil {
		t.Fatal(err)
	}
	if asked := stored.Action.GetEnclave(); stored.Action.GetKind() != uint32(SidecarActionEnclaveCreate) || asked.GetIncarnation() != next.Incarnation ||
		asked.GetReserveMonth() != 2 || asked.GetReserveNanoUsd() != 0 {
		t.Fatal("the person was asked for", asked)
	}
}

// §43.7: the shipped client offers imports on the one image a new room is made of now, and only where the signed policy
// says which skills that image holds.
func TestEnclaveBrokerSourceImportRoomsImage(t *testing.T) {
	test := newTestEnclaveBrokerSource(t)
	root, end := strings.Repeat("6b", 32), test.net.timeMs+1_000
	image := func(version string, endMs int64, imports string) string {
		return strings.TrimSuffix(testEnclaveRoomImageJson(version, root, endMs), "}") + imports + "}"
	}
	const skills = `,"imports":{"skills":["browse","review"]}`
	test.line = testEnclaveImagesLine(image("ended", test.net.timeMs, skills), image("current", end, skills))
	if offered := test.ImportRoomsImage(); offered == nil || offered.Root[0] != 0x6b || !slices.Equal(offered.Skills, []string{"browse", "review"}) {
		t.Fatalf("%+v", offered)
	}
	test.line = testEnclaveImagesLine(image("current", end, `,"imports":{"skills":[]}`))
	if offered := test.ImportRoomsImage(); offered == nil || offered.Skills == nil || len(offered.Skills) != 0 {
		t.Fatalf("an image with no skill of its own: %+v", offered)
	}
	for name, line := range map[string]string{
		"no policy":            "",
		"no word of imports":   testEnclaveImagesLine(image("current", end, "")),
		"another image has it": testEnclaveImagesLine(image("current", end, ""), image("later", end, skills)),
		"it ended":             testEnclaveImagesLine(image("current", test.net.timeMs, skills)),
	} {
		test.line = line
		if offered := test.ImportRoomsImage(); offered != nil {
			t.Errorf("%s: %+v", name, offered)
		}
	}
	for name, line := range map[string]string{
		"no payload root": strings.Replace(testEnclaveImagesLine(image("v", end, skills)), `,"payload_root_sha256":"`+root+`","expires_ms":`+strconv.FormatInt(end, 10), "", 1),
		"no skills":       testEnclaveImagesLine(image("v", end, `,"imports":{}`)),
		"null skills":     testEnclaveImagesLine(image("v", end, `,"imports":{"skills":null}`)),
		"out of order":    testEnclaveImagesLine(image("v", end, `,"imports":{"skills":["review","browse"]}`)),
		"one twice":       testEnclaveImagesLine(image("v", end, `,"imports":{"skills":["review","review"]}`)),
		"no name":         testEnclaveImagesLine(image("v", end, `,"imports":{"skills":[""]}`)),
	} {
		if parsed, err := ParseEnclavePolicyLine([]byte(line), nil); parsed != nil || !errors.Is(err, ErrEnclavePolicyPins) {
			t.Errorf("%s: %+v, %v", name, parsed, err)
		}
	}
}
