//go:build !ios_extension && !sidecar_http

// Human-only input (§37.14 to §37.20). The private host is a fixture,
// separate from the agent. All material in these tests is synthetic.
package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// A host that signs the data it was actually shown. It never signs a
// different destination, altered deadline or changed reuse choice.
type testHumanHost struct {
	text        string
	use         string
	prompt      *HumanInputRequest
	calls       int
	declined    bool
	wrongDevice bool
	changed     bool
	held        []byte
}

// Captures a request exactly as a local dialog sees it.
func (self *testHumanHost) Prompt(ctx context.Context, request *HumanInputRequest) (*HumanInputAnswer, error) {
	self.calls++
	self.prompt = request
	if self.declined {
		return nil, ErrHumanInputDeclined
	}
	result := &HumanInputAnswer{DeviceId: request.DeviceId}
	for _, field := range request.Fields {
		value := []byte(self.text)
		if field.Saved {
			value = nil
		}
		self.held = value
		result.Values = append(result.Values, value)
		result.Uses = append(result.Uses, self.use)
	}
	if self.wrongDevice {
		result.DeviceId = NewId()
	}
	if self.changed {
		request.Call = "altered"
	}
	result.Proof, _ = request.Approval(result.Uses)
	return result, nil
}

// Only an identical request is approved by the fixture.
func (self *testHumanHost) Verify(_ context.Context, _ Id, message, proof []byte) error {
	if !bytes.Equal(message, proof) {
		return ErrHumanInputDeclined
	}
	return nil
}

// The dialog fixture always has a device and a host.
func newTestHuman(t *testing.T, host *testHumanHost) *HumanInput {
	t.Helper()
	settings := DefaultHumanInputSettings()
	settings.DeviceId = NewId()
	settings.Host = host
	input, err := NewHumanInput(settings)
	if err != nil {
		t.Fatal(err)
	}
	return input
}

// Escaped delimiters, duplicate keys and an unsupported field must
// fail before a tool has any opportunity to ask for a value.
func TestHumanInputFields(t *testing.T) {
	tests := []struct {
		tool     string
		data     string
		accepted bool
	}{
		{tool: "bash", data: `{"command":"read < ⟦ask:password:Docker Hub⟧"}`, accepted: true},
		{tool: "ssh_exec", data: `{"host":"studio","command":"read < ⟦ask:password:Docker Hub⟧"}`, accepted: true},
		{tool: "ssh_exec", data: `{"host":"studio","command":"read","stdin":"⟦ask:password:Docker Hub⟧"}`},
		{tool: "ssh_exec", data: `{"host":"⟦ask:text:Name⟧","command":"read"}`},
		{tool: "service_call", data: `{"body":{"x":["⟦ask:code:First⟧","⟦secret:other⟧"]}}`, accepted: true},
		{tool: "service_call", data: `{"query":{"x":"\u27e6ask:password:Docker\u27e7"}}`},
		{tool: "service_call", data: `{"body":{"⟦ask:code:Name⟧":"x"}}`},
		{tool: "service_call", data: `{"body":"ok","body":"⟦ask:code:Name⟧"}`},
		{tool: "service_call", data: `{"headers":{"X-Name":"⟦ask:text:Name⟧"}}`},
		{tool: "web_fetch", data: `{"url":"⟦ask:text:Name⟧"}`},
		{tool: "bash", data: `{"command":"⟦ask:password:a;exit⟧"}`},
		{tool: "bash", data: `{"command":"⟦ask:password:name"}`},
		{tool: "bash", data: `{"command":"⟦ask:code: ⟧"}`},
	}
	for i, test := range tests {
		if (CheckHumanInput(test.tool, []byte(test.data)) == nil) != test.accepted {
			t.Fatalf("field case %d", i)
		}
	}
}

// A dialog's host that sees whether the time of the held call that asks runs.
type testHumanHeldHost struct {
	testHumanHost
	// whether the call's own time stands still
	still bool
	// whether it stood still at each prompt
	stood []bool
}

func (self *testHumanHeldHost) Prompt(ctx context.Context, request *HumanInputRequest) (*HumanInputAnswer, error) {
	self.stood = append(self.stood, self.still)
	return self.testHumanHost.Prompt(ctx, request)
}

// The limit that a caller sets on a held call, MCP's 30 s, is none on the person who types: it stands still while the
// dialog stands, and runs again before the value goes anywhere (HUMAN-10; DESIGN-COMPUTE 37.15). A call that may not go on
// then has no value.
func TestHumanInputWaitsOutsideItsCallsTime(t *testing.T) {
	for _, declined := range []bool{false, true} {
		for _, ended := range []error{nil, context.Canceled} {
			host := &testHumanHeldHost{testHumanHost: testHumanHost{text: "fictional value", declined: declined}}
			settings := DefaultHumanInputSettings()
			settings.DeviceId, settings.Host = NewId(), host
			input, err := NewHumanInput(settings)
			if err != nil {
				t.Fatal(err)
			}
			resumed := 0
			ctx := WithProgramImportWait(t.Context(), func(context.Context) func() error {
				host.still = true
				return func() error {
					host.still = false
					resumed += 1
					return ended
				}
			})
			request := HumanInputRequest{RunId: NewId(), Tool: "service_call", Destination: HumanDestination{Origin: "https://demo.example:443"}}
			values, err := input.resolve(ctx, request, []HumanInputField{{Kind: "code", Label: "Code"}})
			input.EndRun(request.RunId)
			if !slices.Equal(host.stood, []bool{true}) || host.still || resumed != 1 {
				t.Errorf("declined %t, ended %v: the call's time stood still at the prompts: %v, and still does: %t; it ran again %d times",
					declined, ended, host.stood, host.still, resumed)
			}
			if given := values != nil && err == nil; given != (!declined && ended == nil) {
				t.Errorf("declined %t, ended %v: the call has the value: %t, %v", declined, ended, given, err)
			}
			if values != nil {
				values.close()
			}
		}
	}
}

// A request binds its destination, deadline and the submitting device.
// Two explicit declines end further prompts for the same field.
func TestHumanInputPresence(t *testing.T) {
	host := &testHumanHost{text: "fictional value"}
	input := newTestHuman(t, host)
	request := HumanInputRequest{RunId: NewId(), Tool: "service_call", Destination: HumanDestination{Origin: "https://demo.example:443"}}
	defer input.EndRun(request.RunId)
	fields := []HumanInputField{{Kind: "code", Label: "Code"}}
	check := func(want error) {
		t.Helper()
		values, err := input.resolve(t.Context(), request, fields)
		if values != nil || !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	host.wrongDevice = true
	check(ErrHumanInputUnavailable)
	host.wrongDevice = false
	host.changed = true
	check(ErrHumanInputUnavailable)
	host.changed = false
	host.use = HumanInputUseRun
	check(ErrHumanInputField)
	if !bytes.Equal(host.held, make([]byte, len(host.held))) {
		t.Fatal("dialog buffer retained")
	}
	request.NotAfterMs = time.Unix(1, 0).UnixMilli()
	check(ErrHumanInputDeclined)
	request.NotAfterMs = 0
	host.declined = true
	check(ErrHumanInputDeclined)
	check(ErrHumanInputDeclined)
	before := host.calls
	check(ErrHumanInputRepeated)
	if host.calls != before {
		t.Fatal("asked again")
	}
}

// A run grant never follows an account change, taint or the run's end.
// The returned body, its JSON escapes and an encoded echo are all checked.
func TestHumanInputReuseAndEcho(t *testing.T) {
	host := &testHumanHost{text: "fictional violet 12345", use: HumanInputUseRun}
	input := newTestHuman(t, host)
	request := HumanInputRequest{RunId: NewId(), Tool: "service_call", Call: "⟦ask:password:Secret⟧", Destination: HumanDestination{Origin: "https://demo.example:443"}}
	defer input.EndRun(request.RunId)
	field := HumanInputField{Kind: "password", Label: "Secret"}
	check := func(want int) {
		t.Helper()
		values, err := input.resolve(t.Context(), request, []HumanInputField{field})
		if err != nil {
			t.Fatal(err)
		}
		defer values.close()
		if host.calls != want || string(values.byField[field]) != host.text {
			t.Fatal("unexpected reuse")
		}
		encoded := base64.StdEncoding.EncodeToString([]byte(host.text))
		for _, echo := range []string{host.text, encoded, `{"x":"fictional \u0076iolet 12345"}`} {
			if masked := values.maskBody([]byte(echo)); !bytes.Contains(masked, []byte("[REDACTED:")) || bytes.Contains(masked, []byte(host.text)) {
				t.Fatal("echo survived")
			}
		}
		card, _ := json.Marshal(host.prompt)
		if strings.Contains(string(card), host.text) {
			t.Fatal("dialog captured the value")
		}
	}
	check(1)
	check(1)
	request.Destination.ConnectionId = NewId()
	check(2)
	request.Tainted = true
	check(3)
	request.Tainted = false
	input.EndRun(request.RunId)
	check(4)
}

// A run that read outside content is asked for every call, so its dialog offers no reuse and nothing is held for it.
func TestHumanInputTaintedHoldsNothing(t *testing.T) {
	field := HumanInputField{Kind: "password", Label: "Secret"}
	for _, tainted := range []bool{false, true} {
		host := &testHumanHost{text: "fictional violet 13579", use: HumanInputUseRun}
		input := newTestHuman(t, host)
		request := HumanInputRequest{RunId: NewId(), Tool: "ssh_exec", Tainted: tainted, Destination: HumanDestination{Origin: "studio", EnclaveId: NewId()}}
		values, err := input.resolve(t.Context(), request, []HumanInputField{field})
		if err != nil {
			t.Fatal(err)
		}
		values.close()
		if held := len(input.runs[request.RunId].held); held != map[bool]int{false: 1, true: 0}[tainted] || request.CanUseForRun(field) == tainted {
			t.Errorf("tainted %t: %d values held, offered %t", tainted, held, request.CanUseForRun(field))
		}
		input.EndRun(request.RunId)
	}
	for _, field := range []HumanInputField{{Kind: "code", Label: "Code"}, {Label: "saved", Saved: true}} {
		if (&HumanInputRequest{}).CanUseForRun(field) {
			t.Errorf("a reuse is offered for %+v", field)
		}
	}
}

// A value kept for the run is erased eight hours after the person gave it,
// however long the run lasts, and an echo of it stays redacted to the end.
func TestHumanInputHeldExpires(t *testing.T) {
	host := &testHumanHost{text: "fictional violet 67890", use: HumanInputUseRun}
	clock := newHarnessTestClock()
	settings := DefaultHumanInputSettings()
	settings.DeviceId = NewId()
	settings.Host = host
	settings.Clock = clock
	input, err := NewHumanInput(settings)
	if err != nil {
		t.Fatal(err)
	}
	request := HumanInputRequest{RunId: NewId(), Tool: "service_call", Destination: HumanDestination{Origin: "https://demo.example:443"}}
	defer input.EndRun(request.RunId)
	field := HumanInputField{Kind: "password", Label: "Secret"}
	check := func(want int) {
		t.Helper()
		values, err := input.resolve(t.Context(), request, []HumanInputField{field})
		if err != nil {
			t.Fatal(err)
		}
		defer values.close()
		if host.calls != want {
			t.Fatalf("asked %d times, want %d", host.calls, want)
		}
	}
	check(1)
	clock.Advance(settings.RunLifetime - time.Second)
	check(1)
	clock.Advance(time.Second)
	if held := input.runs[request.RunId].held; len(held) != 0 {
		t.Fatal("the value outlived its hours")
	}
	if masked := input.echoesForRun(request.RunId).mask([]byte(host.text)); bytes.Contains(masked, []byte(host.text)) {
		t.Fatal("a late echo survived")
	}
	check(2)
	clock.Advance(settings.RunLifetime - time.Second)
	check(2)
}

// A synthetic owner-bound repository. Only the matching destination can
// open its fixture, and every open returns a new, caller-owned buffer.
type testHumanVault struct {
	destination HumanDestination
	name        string
	value       []byte
	opens       int
	// the saved value's, made at its first use where a test saved none
	entry Id
	// runs as an open is about to answer, nil for none
	opened  func()
	changed func()
}

// Keeps a private fixture copy for the duration of the test.
func (self *testHumanVault) Save(ctx context.Context, destination HumanDestination, field HumanInputField, value []byte) error {
	self.destination = destination
	self.name = field.Label
	self.value = bytes.Clone(value)
	self.entry = NewId()
	return nil
}

// An absent name or changed destination denies the call.
func (self *testHumanVault) Open(ctx context.Context, destination HumanDestination, name string) ([]byte, Id, error) {
	if destination != self.destination || name != self.name {
		return nil, Id{}, ErrHumanInputUnavailable
	}
	self.opens++
	if self.entry == (Id{}) {
		self.entry = NewId()
	}
	value, entry := bytes.Clone(self.value), self.entry
	if self.opened != nil {
		self.opened()
	}
	return value, entry, nil
}

// Only the value that was saved last, until its erasure.
func (self *testHumanVault) Stands(entry Id) bool {
	return entry != (Id{}) && entry == self.entry
}

// One run at a time watches in these tests.
func (self *testHumanVault) Watch(changed func()) (stop func()) {
	self.changed = changed
	return func() { self.changed = nil }
}

// Erases the value, and tells the run that holds it.
func (self *testHumanVault) erase() {
	self.destination, self.name, self.value, self.entry = HumanDestination{}, "", nil, Id{}
	if self.changed != nil {
		self.changed()
	}
}

// A saved name asks once per run. No proof or a changed account must
// never open the saved value for a second destination.
func TestHumanInputSaved(t *testing.T) {
	host := &testHumanHost{text: "synthetic violet", use: HumanInputSave}
	vault := &testHumanVault{}
	settings := DefaultHumanInputSettings()
	settings.DeviceId = NewId()
	settings.Host = host
	settings.Vault = vault
	input, err := NewHumanInput(settings)
	if err != nil {
		t.Fatal(err)
	}
	request := HumanInputRequest{RunId: NewId(), Tool: "service_call", Destination: HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId()}}
	defer input.EndRun(request.RunId)
	named := HumanInputField{Kind: "text", Label: "Demo"}
	values, err := input.resolve(t.Context(), request, []HumanInputField{named})
	if err != nil {
		t.Fatal(err)
	}
	values.close()
	host.use = ""
	named = HumanInputField{Label: "Demo", Saved: true}
	for range 2 {
		values, err = input.resolve(t.Context(), request, []HumanInputField{named})
		if err != nil || string(values.byField[named]) != host.text {
			t.Fatal("saved entry missing", err)
		}
		values.close()
	}
	if host.calls != 2 || vault.opens != 1 {
		t.Fatal("wrong saved confirmation count")
	}
	request.Destination.ConnectionId = NewId()
	if _, err := input.resolve(t.Context(), request, []HumanInputField{named}); !errors.Is(err, ErrHumanInputUnavailable) {
		t.Fatal("changed account accepted")
	}
}

// A vault that also says where its one name is bound.
type testHumanBoundVault struct {
	testHumanVault
	kind   string
	erased bool
}

// Reads the binding and never the value.
func (self *testHumanBoundVault) Binding(ctx context.Context, name string) (*HumanSecret, error) {
	if self.erased || name != self.name {
		return nil, ErrHumanInputUnavailable
	}
	return &HumanSecret{Name: self.name, Kind: self.kind, Destination: self.destination, SavedAtMs: 1}, nil
}

// A saved name used at another destination asks for a new value there and
// says where the saved one goes. It once asked for a confirmation, and then
// failed. An erased name asks nothing at all.
func TestHumanInputSavedElsewhere(t *testing.T) {
	host := &testHumanHost{text: "synthetic heather"}
	home := HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId()}
	vault := &testHumanBoundVault{testHumanVault: testHumanVault{destination: home, name: "Demo", value: []byte("synthetic violet")}, kind: "token"}
	settings := DefaultHumanInputSettings()
	settings.DeviceId = NewId()
	settings.Host = host
	settings.Vault = vault
	input, err := NewHumanInput(settings)
	if err != nil {
		t.Fatal(err)
	}
	named := HumanInputField{Label: "Demo", Saved: true}
	request := HumanInputRequest{RunId: NewId(), Tool: "service_call", Destination: home}
	defer input.EndRun(request.RunId)
	check := func(want string, warning string, prompts int) {
		t.Helper()
		values, err := input.resolve(t.Context(), request, []HumanInputField{named})
		if err != nil {
			t.Fatal(err)
		}
		defer values.close()
		if string(values.byField[named]) != want || host.calls != prompts || host.prompt.Destination.Warning != warning {
			t.Fatalf("%d dialogs, the last warning %q", host.calls, host.prompt.Destination.Warning)
		}
		// what the warning says, for a dialog that has its own words
		if saved := host.prompt.SavedFor; (len(saved) == 1 && saved["Demo"] == "https://demo.example:443") != (warning != "") || warning == "" && len(saved) != 0 {
			t.Fatalf("the last dialog of %d says that values are saved for %q", host.calls, saved)
		}
	}
	check("synthetic violet", "", 1)
	if fields := host.prompt.Fields; len(fields) != 1 || fields[0] != named {
		t.Fatalf("the saved name's own destination asked for %+v", fields)
	}
	request.Destination.Origin = "https://mirror.example:443"
	const elsewhere = "Your saved Demo is for https://demo.example:443 and is not used here."
	check("synthetic heather", elsewhere, 2)
	if fields := host.prompt.Fields; len(fields) != 1 || fields[0] != (HumanInputField{Kind: "token", Label: "Demo"}) {
		t.Fatalf("another destination asked for %+v", fields)
	}
	host.use = HumanInputUseRun
	check("synthetic heather", elsewhere, 3)
	check("synthetic heather", elsewhere, 3)
	if vault.opens != 1 {
		t.Fatalf("the saved value was opened %d times", vault.opens)
	}
	vault.erased = true
	request.Destination = home
	if values, err := input.resolve(t.Context(), request, []HumanInputField{named}); values != nil || !errors.Is(err, ErrHumanInputUnavailable) || host.calls != 3 {
		t.Fatalf("an erased name filled a call or opened a dialog: %v", err)
	}
}

// A vault of several names, as the device's own store keeps them: a name
// opens at exactly the destination it was saved for, and is saved once.
type testHumanNamesVault struct {
	saved  map[string]HumanSecret
	values map[string]string
	// each name's entry, made at its first use
	entries map[string]Id
}

// Refuses a taken name.
func (self *testHumanNamesVault) Save(ctx context.Context, destination HumanDestination, field HumanInputField, value []byte) error {
	if _, taken := self.saved[field.Label]; taken {
		return ErrHumanInputUnavailable
	}
	self.saved[field.Label] = HumanSecret{Name: field.Label, Kind: field.Kind, Destination: destination, SavedAtMs: 1}
	self.values[field.Label] = string(value)
	return nil
}

// Compares the whole destination.
func (self *testHumanNamesVault) Open(ctx context.Context, destination HumanDestination, name string) ([]byte, Id, error) {
	if saved, ok := self.saved[name]; !ok || saved.Destination != destination {
		return nil, Id{}, ErrHumanInputUnavailable
	}
	if self.entries == nil {
		self.entries = map[string]Id{}
	}
	if self.entries[name] == (Id{}) {
		self.entries[name] = NewId()
	}
	return []byte(self.values[name]), self.entries[name], nil
}

// Nothing is erased in these tests.
func (self *testHumanNamesVault) Stands(entry Id) bool {
	for _, saved := range self.entries {
		if saved == entry {
			return true
		}
	}
	return false
}

// See Stands.
func (self *testHumanNamesVault) Watch(changed func()) (stop func()) {
	return func() {}
}

// Reads the binding and never the value.
func (self *testHumanNamesVault) Binding(ctx context.Context, name string) (*HumanSecret, error) {
	saved, ok := self.saved[name]
	if !ok {
		return nil, ErrHumanInputUnavailable
	}
	return &saved, nil
}

// A person who picks Save wherever the dialog offers it.
type testHumanSavingHost struct {
	testHumanHost
}

// Signs the choices it made.
func (self *testHumanSavingHost) Prompt(ctx context.Context, request *HumanInputRequest) (*HumanInputAnswer, error) {
	answer, err := self.testHumanHost.Prompt(ctx, request)
	if err != nil {
		return nil, err
	}
	for i, field := range request.Fields {
		if request.CanSave(field) {
			answer.Uses[i] = HumanInputSave
		}
	}
	answer.Proof, err = request.Approval(answer.Uses)
	return answer, err
}

// A name saved for another destination changes nothing for the rest of its
// call: the other saved name opens, a new value is saved for the call's own
// destination, and Save is not offered for the taken name. The dialog's
// warning once became part of all three bindings, and a Save over the taken
// name failed the call after the person had answered.
func TestHumanInputSavedElsewhereBesideOthers(t *testing.T) {
	away := HumanDestination{Origin: "https://mirror.example:443", ConnectionId: NewId()}
	here := HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId()}
	const elsewhere = "Your saved Away is for https://mirror.example:443 and is not used here."
	vault := &testHumanNamesVault{
		saved: map[string]HumanSecret{
			"Away": {Name: "Away", Kind: "token", Destination: away, SavedAtMs: 1},
			"Here": {Name: "Here", Kind: "token", Destination: here, SavedAtMs: 1},
		},
		values: map[string]string{"Away": "synthetic violet", "Here": "synthetic plum"},
	}
	host := &testHumanSavingHost{testHumanHost: testHumanHost{text: "synthetic heather"}}
	settings := DefaultHumanInputSettings()
	settings.DeviceId = NewId()
	settings.Host = host
	settings.Vault = vault
	input, err := NewHumanInput(settings)
	if err != nil {
		t.Fatal(err)
	}
	savedAway := HumanInputField{Label: "Away", Saved: true}
	savedHere := HumanInputField{Label: "Here", Saved: true}
	fresh := HumanInputField{Kind: "token", Label: "Fresh"}
	savedFresh := HumanInputField{Label: "Fresh", Saved: true}
	for _, step := range []struct {
		name    string
		fields  []HumanInputField
		want    []string
		asked   []HumanInputField
		warning string
	}{
		{
			name: "a saved name of this destination beside it", fields: []HumanInputField{savedAway, savedHere},
			want:  []string{"synthetic heather", "synthetic plum"},
			asked: []HumanInputField{{Kind: "token", Label: "Away"}, savedHere}, warning: elsewhere,
		},
		{
			name: "a new value saved beside it", fields: []HumanInputField{savedAway, fresh},
			want:  []string{"synthetic heather", "synthetic heather"},
			asked: []HumanInputField{{Kind: "token", Label: "Away"}, fresh}, warning: elsewhere,
		},
		{
			name: "that value in a later run", fields: []HumanInputField{savedFresh},
			want: []string{"synthetic heather"}, asked: []HumanInputField{savedFresh},
		},
		{
			name: "the taken name alone", fields: []HumanInputField{savedAway},
			want: []string{"synthetic heather"}, asked: []HumanInputField{{Kind: "token", Label: "Away"}}, warning: elsewhere,
		},
		{
			name: "a new value under a name saved here", fields: []HumanInputField{{Kind: "token", Label: "Here"}},
			want: []string{"synthetic heather"}, asked: []HumanInputField{{Kind: "token", Label: "Here"}},
		},
	} {
		request := HumanInputRequest{RunId: NewId(), Tool: "service_call", Destination: here}
		values, err := input.resolve(t.Context(), request, step.fields)
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		for i, field := range step.fields {
			if got := string(values.byField[field]); got != step.want[i] {
				t.Errorf("%s: %s was filled with %q, want %q", step.name, field.Label, got, step.want[i])
			}
		}
		if !slices.Equal(host.prompt.Fields, step.asked) || host.prompt.Destination.Warning != step.warning {
			t.Errorf("%s: asked for %+v with the warning %q", step.name, host.prompt.Fields, host.prompt.Destination.Warning)
		}
		values.close()
		input.EndRun(request.RunId)
	}
	if saved := vault.saved["Fresh"]; saved.Destination != here {
		t.Errorf("the new value was saved for %+v", saved.Destination)
	}
	if saved := vault.saved["Away"]; saved.Destination != away || vault.values["Away"] != "synthetic violet" {
		t.Errorf("the value saved elsewhere changed: %+v", saved)
	}
	if vault.values["Here"] != "synthetic plum" {
		t.Error("the value saved here was replaced")
	}

	// a value confirmed for the run fills without asking when the other name joins the call
	request := HumanInputRequest{RunId: NewId(), Tool: "service_call", Destination: here}
	defer input.EndRun(request.RunId)
	for _, fields := range [][]HumanInputField{{savedHere}, {savedAway, savedHere}} {
		values, err := input.resolve(t.Context(), request, fields)
		if err != nil {
			t.Fatal(err)
		}
		values.close()
	}
	if slices.Contains(host.prompt.Fields, savedHere) {
		t.Error("the run's own value was asked for again")
	}

	// a dialog that saves over the taken name anyway is refused before anything is kept
	forced := &testHumanHost{text: "synthetic heather", use: HumanInputSave}
	settings.Host = forced
	if input, err = NewHumanInput(settings); err != nil {
		t.Fatal(err)
	}
	request.RunId = NewId()
	defer input.EndRun(request.RunId)
	other := HumanInputField{Kind: "token", Label: "Other"}
	if values, err := input.resolve(t.Context(), request, []HumanInputField{other, savedAway}); values != nil || !errors.Is(err, ErrHumanInputField) {
		t.Errorf("a save over a taken name: %v", err)
	}
	if _, kept := vault.saved["Other"]; kept {
		t.Error("a refused answer saved its other value")
	}
}

// A vault whose saved values do not read, which counts who asks.
type testHumanUnreadVault struct {
	testHumanNamesVault
	askedCount int
}

func (self *testHumanUnreadVault) Binding(ctx context.Context, name string) (*HumanSecret, error) {
	self.askedCount++
	return nil, errHumanInputUnread
}

// The saved values may take seconds to not read. A call that asks for three
// new values asks for their names once, not once each, before its dialog.
func TestHumanInputAsksAnUnreadVaultOnce(t *testing.T) {
	vault := &testHumanUnreadVault{}
	settings := DefaultHumanInputSettings()
	settings.DeviceId = NewId()
	settings.Host = &testHumanHost{}
	settings.Vault = vault
	input, err := NewHumanInput(settings)
	if err != nil {
		t.Fatal(err)
	}
	request := &HumanInputRequest{Fields: []HumanInputField{{Kind: "text", Label: "one"}, {Kind: "text", Label: "two"}, {Kind: "text", Label: "three"}}}
	input.noteSavedNames(t.Context(), request)
	if vault.askedCount != 1 || len(request.SavedNames) != 0 {
		t.Errorf("asked %d times, with %q taken for saved", vault.askedCount, request.SavedNames)
	}
}

// A call waits for its answer while another saves the name it asks for. The
// person was offered Save and chose the run, so the answer still fills the
// call. A stand-in whose binding changed meanwhile asks another question, and
// takes none.
func TestHumanInputParkedWhileItsNameIsSaved(t *testing.T) {
	here := HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId()}
	vault := &testHumanNamesVault{saved: map[string]HumanSecret{}, values: map[string]string{}}
	settings := DefaultHumanInputSettings()
	settings.DeviceId = NewId()
	settings.Host = &testHumanHost{}
	settings.Vault = vault
	input, err := NewHumanInput(settings)
	if err != nil {
		t.Fatal(err)
	}
	runId := NewId()
	defer input.EndRun(runId)
	fresh := HumanInputField{Kind: "token", Label: "Fresh"}
	asked := HumanInputRequest{
		RequestId: NewId(), DeviceId: settings.DeviceId, RunId: runId, Tool: "service_call", Destination: here,
		Fields: []HumanInputField{fresh}, NotAfterMs: input.settings.Clock.Now().Add(time.Minute).UnixMilli(),
	}
	input.noteSavedNames(t.Context(), &asked)
	if !asked.CanSave(fresh) {
		t.Fatal("a name nobody saved cannot be saved")
	}
	input.stateLock.Lock()
	run, err := input.runWithLock(runId)
	input.stateLock.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Save(t.Context(), here, fresh, []byte("synthetic violet")); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		name   string
		change func(request *HumanInputRequest)
		taken  bool
	}{
		{name: "the same question", change: func(request *HumanInputRequest) { input.noteSavedNames(t.Context(), request) }, taken: true},
		{name: "another warning", change: func(request *HumanInputRequest) { request.Destination.Warning = "Your saved Fresh is elsewhere." }},
	} {
		pending := &harnessHumanPrompt{input: input, run: run, request: asked, answer: make(chan *HumanInputAnswer, 1)}
		pending.answer <- &HumanInputAnswer{DeviceId: settings.DeviceId}
		again := asked
		step.change(&again)
		answer, err := pending.take(t.Context(), input, run, &again)
		if (answer != nil) != step.taken || (err == nil) != step.taken {
			t.Errorf("%s: %v, want an answer %t", step.name, err, step.taken)
		}
		if step.taken && !again.CanSave(fresh) {
			t.Errorf("%s: the choices changed after the person had them", step.name)
		}
	}
}

// A host whose person erases a saved value while the dialog stands.
type testErasingHost struct {
	*testHumanHost
	during func()
}

// See HumanInputHost.
func (self *testErasingHost) Prompt(ctx context.Context, request *HumanInputRequest) (*HumanInputAnswer, error) {
	if self.during != nil {
		self.during()
	}
	return self.testHumanHost.Prompt(ctx, request)
}

// An erasure that comes while a call is being filled ends that use too: one
// before the person confirmed, one just after the value was opened, and one
// while the same dialog waits for another field.
func TestHumanInputErasedDuringCall(t *testing.T) {
	saved, code := HumanInputField{Label: "Demo", Saved: true}, HumanInputField{Kind: "code", Label: "Code"}
	for _, test := range []struct {
		name string
		// the run had the value already
		confirmed bool
		opened    bool
		fields    []HumanInputField
	}{
		{name: "before the open", fields: []HumanInputField{saved}},
		{name: "after the open", opened: true, fields: []HumanInputField{saved}},
		{name: "beside another field", confirmed: true, fields: []HumanInputField{saved, code}},
	} {
		vault, host := &testHumanVault{}, &testErasingHost{testHumanHost: &testHumanHost{text: "826401"}}
		settings := DefaultHumanInputSettings()
		settings.DeviceId = NewId()
		settings.Host = host
		settings.Vault = vault
		input, err := NewHumanInput(settings)
		if err != nil {
			t.Fatal(test.name+":", err)
		}
		request := HumanInputRequest{RunId: NewId(), Tool: "service_call", Destination: HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId()}}
		if err := vault.Save(t.Context(), request.Destination, HumanInputField{Kind: "text", Label: saved.Label}, []byte("synthetic violet")); err != nil {
			t.Fatal(test.name+":", err)
		}
		if test.confirmed {
			values, err := input.resolve(t.Context(), request, []HumanInputField{saved})
			if err != nil {
				t.Fatal(test.name+":", err)
			}
			values.close()
		}
		if test.opened {
			vault.opened = vault.erase
		} else {
			host.during = vault.erase
		}
		if values, err := input.resolve(t.Context(), request, test.fields); values != nil || !errors.Is(err, ErrHumanInputUnavailable) {
			t.Fatalf("%s: a call has the erased value: %v", test.name, err)
		}
		if len(input.runs[request.RunId].held) != 0 {
			t.Fatal(test.name + ": the run keeps a copy of the erased value")
		}
		input.EndRun(request.RunId)
		if vault.changed != nil {
			t.Fatal(test.name + ": a run that ended still watches")
		}
	}
}

// A short one-time code remains private when the destination echoes it
// as an encoded string, a number, or a key in a structured response.
func TestHumanInputShortCodeEcho(t *testing.T) {
	host := &testHumanHost{text: "826401"}
	input := newTestHuman(t, host)
	request := HumanInputRequest{RunId: NewId(), Tool: "service_call", Destination: HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId()}}
	defer input.EndRun(request.RunId)
	values, err := input.resolve(t.Context(), request, []HumanInputField{{Kind: "code", Label: "Fixture"}})
	if err != nil {
		t.Fatal(err)
	}
	defer values.close()
	for form, data := range loadRedactTestCorpus(t).Forms(host.text) {
		if clean := values.mask(data); !bytes.Contains(clean, []byte("[REDACTED:")) || bytes.Contains(clean, data) {
			t.Errorf("short code in %s", form)
		}
	}
	reply := []byte(`{"pin":826401,"826401":"ok","n":47}`)
	clean := values.maskBody(reply)
	if !json.Valid(clean) || bytes.Contains(clean, []byte(host.text)) || bytes.Count(clean, []byte("[REDACTED:")) != 2 || !bytes.Contains(clean, []byte(`"n":47`)) {
		t.Error("numeric echo was exposed or corrupted the response")
	}
}
