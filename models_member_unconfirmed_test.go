//go:build !ios_extension && !sidecar_http && !js

// The settings of a member whose newest versions a removed device wrote (models_member_unconfirmed.go): what the person
// limited there holds until they answer, also with a thief's looser version on top, and their answer ends the question.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The laptop's settings, the person's stricter ones from the phone over them, and the thief's loose ones on top, written
// with the phone before it was removed.
const (
	testMemberOwnSettings    = `{"version":1,"models":{"allow":["local-gemma-4-e4b-off","local-gemma-4-e2b-off"],"default":"local-gemma-4-e2b-off"}}`
	testMemberStrictSettings = `{"version":1,"approvals":{"mode":"ask"},"models":{"allow":["local-gemma-4-e4b-off"],"tee_only":true,"mcp_mail":false,"default":"local-gemma-4-e4b-off"},"harness":{"cache_longer":"off"}}`
	testMemberLooseSettings  = `{"version":1,"approvals":{"mode":"auto"},"models":{"allow":["*"],"tee_only":false,"mcp_mail":true,"sign_in_mail":"allow"},"harness":{"cache_longer":"auto"},"compute":{"disclosures":{"approvals:auto":1}}}`
)

func newTestMemberThiefWorld(t *testing.T, looseCount int) *testMemberConfigWorld {
	t.Helper()
	world := newTestRemovedPhoneWorld(t, testMemberOwnSettings, testMemberStrictSettings, 1)
	for range looseCount {
		world.vault.put(world.phone, []byte(testMemberLooseSettings))
	}
	return world
}

func (self *testMemberConfigWorld) models(t *testing.T) *HarnessModelsKeyRead {
	t.Helper()
	read, err := ReadHarnessModelsKey(t.Context(), self.store, self.settings, self.infer)
	if err != nil {
		t.Fatal(err)
	}
	return read
}

// Fails unless the strict values count, and nothing of the thief's.
func (self *testMemberConfigWorld) wantStrict(t *testing.T, label string, read *HarnessModelsKeyRead) {
	t.Helper()
	mode, err := safetyApprovalMode(read.Config)
	if err != nil || mode != safetyApprovalModeAsk {
		t.Errorf("%s: approvals %q, %v", label, mode, err)
	}
	key := read.Key
	if !slices.Equal(key.Allow, []string{"local-gemma-4-e4b-off"}) || !key.TeeOnly || key.SignInMail == HarnessSignInMailAllow {
		t.Errorf("%s: models %+v", label, key)
	}
	if mail, _ := read.Config.Key("models", "mcp_mail"); string(mail) != "false" {
		t.Errorf("%s: MCP sessions' mail is %s", label, mail)
	}
	if mode := harnessCacheLongerMode(read.Config); mode != HarnessCacheLongerOff {
		t.Errorf("%s: longer caching is %s", label, mode)
	}
	if ack, held := read.Config.Key("compute", "disclosures"); held {
		t.Errorf("%s: the thief's acknowledgment counts: %s", label, ack)
	}
	// a choice that limits nothing stays the counting version's
	if key.Default != "local-gemma-4-e2b-off" {
		t.Errorf("%s: the default model is %q", label, key.Default)
	}
}

func testMemberUnconfirmedNames(read *MemberHarnessConfigRead) []string {
	names := []string{}
	for _, entry := range read.Unconfirmed {
		names = append(names, entry.Name)
	}
	return names
}

// One loose version over the strict one, and 300, past what one read takes: the strict values count either way, and
// only while versions are unread does every model wait.
func TestMemberSettingStaysStrictUnderALooserVersion(t *testing.T) {
	for _, looseCount := range []int{1, 300} {
		world := newTestMemberThiefWorld(t, looseCount)
		read := world.models(t)
		if looseCount == 300 {
			if !read.Unreadable || !read.ToConfirm {
				t.Fatalf("with versions unread the models don't wait: %+v", read)
			}
			refused := &ComputeModelRefusedError{}
			if err := NewComputeModelGate(nil, read, world.infer).Allows("local-gemma-4-e4b-off", ComputeLabelLocal); !errors.As(err, &refused) || refused.Rule != ComputeModelRuleToConfirm || refused.Reason == "" {
				t.Fatalf("with versions unread a model of this device: %v", err)
			}
			// the next read gets to the strict one
			read = world.models(t)
		}
		if read.Unreadable || read.ToConfirm {
			t.Fatalf("over %d versions the models wait: %+v", looseCount, read)
		}
		world.wantStrict(t, "read", read)
		want := []string{"approvals", "harness.cache_longer", "models.allow", "models.mcp_mail", "models.tee_only"}
		if names := testMemberUnconfirmedNames(read.Config); !slices.Equal(names, want) {
			t.Errorf("to confirm: %v", names)
		}
		for _, entry := range read.Config.Unconfirmed {
			if entry.Ask {
				t.Errorf("%s asks though every version was read", entry.Name)
			}
			if strings.HasPrefix(entry.Name, "models.") && (entry.SidecarId == nil || *entry.SidecarId != world.phone) {
				t.Errorf("%s names no device", entry.Name)
			}
		}
		if len(read.Config.PassedOverDevices) != 1 || read.Config.PassedOverDevices[0].SidecarId != world.phone {
			t.Errorf("passed over: %+v", read.Config.PassedOverDevices)
		}
	}
}

// The strict version is read, and the thief's go on arriving on top before the read is at its end: it counts all the
// same, with no version read twice.
func TestMemberSettingStaysStrictUnderVersionsThatArriveMeanwhile(t *testing.T) {
	world := newTestRemovedPhoneWorld(t, testMemberOwnSettings, testMemberLooseSettings, 280)
	world.vault.put(world.phone, []byte(testMemberStrictSettings))
	put := func(count int) {
		for range count {
			world.vault.put(world.phone, []byte(testMemberLooseSettings))
		}
	}
	put(20)
	// 256 a read: the first leaves 46 of 302, the second 44 of the 300 above those, and the third gets to the end
	if bound := world.settings.ConfigReadVersionMaxCount; bound != 256 {
		t.Fatalf("a read passes over %d versions", bound)
	}
	readCount := 0
	for _, count := range []int{300, 1, 1, 1} {
		read := world.models(t)
		if readCount += 1; !read.Unreadable {
			break
		}
		put(count)
	}
	if readCount != 3 {
		t.Fatalf("at the end after %d reads, not 3", readCount)
	}
	// each version's place in the history and its bytes once, and a few rounds a read to find where the last one stopped
	if newest, rounds := int(world.vault.newest()), world.vault.roundCount; 2*newest+4*readCount < rounds {
		t.Errorf("%d rounds over %d versions", rounds, newest)
	}
	read := world.models(t)
	if read.Unreadable {
		t.Fatalf("not at the end: %+v", read)
	}
	world.wantStrict(t, "over the arriving ones", read)
	if names := testMemberUnconfirmedNames(read.Config); !slices.Contains(names, "models.tee_only") || slices.ContainsFunc(read.Config.Unconfirmed, func(entry *MemberHarnessConfigUnconfirmed) bool { return entry.Ask }) {
		t.Errorf("to confirm: %v", names)
	}
}

// A fold of older versions joined to one of newer ones says what one fold over all of them says, and where it can't be
// told which of two values is the stricter it asks.
func TestMemberSettingsFoldJoins(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 1125))
	values := map[string][]string{
		"approvals": {`{"mode":"ask"}`, `{"mode":"auto"}`, `7`},
		"models": {`{"allow":["*"]}`, `{"allow":["local-*"],"tee_only":true}`, `{"allow":["local-gemma-4-e4b-off"],"mcp_mail":false}`, `{"tee_only":false,"mcp_mail":true}`,
			`{"residency":{"allow":["DE","US"]}}`, `{"residency":{"deny":["US"]}}`, `{"allow":[],"sign_in_mail":"allow"}`,
			`{"search_engine":"brave"}`, `{"search_engine":"parallel","tee_only":true}`, `{"egress":{"grok":"device"}}`, `{"egress":{"grok":"auto:ca"}}`},
		"harness":      {`{"cache_longer":"off"}`, `{"cache_longer":"auto"}`},
		"compute":      {`{"disclosures":{"approvals:auto":1}}`, `{"disclosures":{}}`},
		"instructions": {`"one"`, `"two"`},
		"auto_marks":   {testSafetyMarksJson(1), testSafetyMarksJson(2, 3), testSafetyMarksJson(1, 3), `7`},
	}
	for round := range 400 {
		folds := []*memberSettingsFold{nil, nil, nil}
		versions := []*MemberHarnessConfigRead{}
		cut := random.IntN(5)
		for i := range 6 {
			fields := []string{`"version":1`}
			for _, name := range slices.Sorted(maps.Keys(values)) {
				if value := random.IntN(len(values[name]) + 1); value != 0 {
					fields = append(fields, `"`+name+`":`+values[name][value-1])
				}
			}
			data := []byte("{" + strings.Join(fields, ",") + "}")
			object, err := parseHarnessJsonObject(data, 0, len(data))
			if err != nil {
				t.Fatal(err)
			}
			read, version := &MemberHarnessConfigRead{data: data, object: object}, &EvsHistoryVersion{Version: uint64(100 - i), SignerSidecarId: Id{byte(1 + random.IntN(3))}, Time: time.UnixMilli(int64(100 - i))}
			versions, folds[0] = append(versions, read), folds[0].with(version, read)
			if part := &folds[1]; i <= cut {
				*part = (*part).with(version, read)
			} else {
				folds[2] = folds[2].with(version, read)
			}
		}
		whole, joined := folds[0], folds[1].join(folds[2])
		named := func(fold *memberSettingsFold) string {
			names := []string{}
			for _, passedOver := range fold.passedOver {
				names = append(names, fmt.Sprintf("%s %d", passedOver.SidecarId, passedOver.TimeMillis))
			}
			return strings.Join(names, ",")
		}
		if named(whole) != named(joined) || whole.newest != joined.newest {
			t.Fatalf("round %d names %s, not %s", round, named(joined), named(whole))
		}
		for _, setting := range memberSettings {
			held, want := joined.settings[setting.name()], whole.settings[setting.name()]
			if held == nil || want == nil {
				if held != want {
					t.Fatalf("round %d, %s: %+v, not %+v", round, setting.name(), held, want)
				}
				continue
			}
			if !held.ask && !want.ask && !harnessJsonSame(held.value, want.value) {
				t.Fatalf("round %d, %s: %s, not %s", round, setting.name(), held.value, want.value)
			}
			for _, read := range versions {
				value, _ := read.Key(setting.path...)
				if stricter, comparable, err := setting.stricter(held.value, value); !setting.isText && !held.ask && err == nil && (!comparable || !harnessJsonSame(stricter, held.value)) {
					t.Fatalf("round %d, %s: %s counts under %s", round, setting.name(), held.value, value)
				}
			}
		}
	}
}

// The person keeps one value as shown and puts another in place of a second. Each is settled for good, over a restart
// too; the others still count at their strictest, now out of the person's own file.
func TestMemberSettingAnswerEndsItsQuestion(t *testing.T) {
	world := newTestMemberThiefWorld(t, 300)
	world.models(t)
	answer := func(answers ...MemberSettingAnswer) *MemberHarnessConfigRead {
		t.Helper()
		change, err := memberSettingsAnswerChange(answers)
		if err != nil {
			t.Fatal(err)
		}
		written, err := world.store.Update(t.Context(), testMemberConfigConfirmed, change)
		if err != nil {
			t.Fatal(err)
		}
		return written
	}
	answer(MemberSettingAnswer{Name: "models.tee_only", Value: json.RawMessage(`true`)}, MemberSettingAnswer{Name: "models.allow", Value: json.RawMessage(`["local-gemma-4-e4b-off","local-gemma-4-e2b-off"]`)})
	for _, label := range []string{"after the answer", "after a restart"} {
		read := world.models(t)
		if read.ToConfirm || !read.Key.TeeOnly || !slices.Equal(read.Key.Allow, []string{"local-gemma-4-e4b-off", "local-gemma-4-e2b-off"}) {
			t.Fatalf("%s: %+v", label, read)
		}
		if names := testMemberUnconfirmedNames(read.Config); !slices.Equal(names, []string{"approvals", "harness.cache_longer", "models.mcp_mail"}) {
			t.Fatalf("%s, to confirm: %v", label, names)
		}
		if mail, _ := read.Config.Key("models", "mcp_mail"); string(mail) != "false" {
			t.Errorf("%s: MCP sessions' mail opened: %s", label, mail)
		}
		world.store = world.storeOf(t, world.laptop)
	}
	written := answer(MemberSettingAnswer{Name: "approvals", Value: json.RawMessage(`{"mode":"auto"}`)}, MemberSettingAnswer{Name: "harness.cache_longer"}, MemberSettingAnswer{Name: "models.mcp_mail"})
	if len(written.Unconfirmed) != 0 {
		t.Fatalf("still to confirm: %+v", written.Unconfirmed)
	}
	world.store = world.storeOf(t, world.laptop)
	read := world.models(t)
	if mode, err := safetyApprovalMode(read.Config); err != nil || mode != safetyApprovalModeAuto || len(read.Config.Unconfirmed) != 0 || len(read.Config.PassedOverDevices) != 0 {
		t.Fatalf("once everything was answered: %q, %v, %+v", mode, err, read.Config)
	}
	for _, key := range []string{memberHarnessConfigUnconfirmedKey, memberHarnessConfigPassedOverKey, memberHarnessConfigOlderBelowKey} {
		if raw, held := read.Config.Key(key); held {
			t.Errorf("the file still holds %s: %s", key, raw)
		}
	}
}

// A removed device had automatic approvals on, alone or as the person had. What counts is ask until they answer, so a
// browser, which turns none on, writes every setting as it was shown, the approvals too. An answer that would turn them
// on is refused there, and nothing is written.
func TestMemberSettingsAreKeptInABrowserOverAutomaticApprovals(t *testing.T) {
	const auto = `{"version":1,"approvals":{"mode":"auto"},"compute":{"disclosures":{"approvals:auto":1}},"models":{"tee_only":true}}`
	for label, own := range map[string]string{"the device alone": testMemberOwnSettings, "the person too": auto} {
		world := newTestRemovedPhoneWorld(t, own, auto, 1)
		world.store.turnsApprovalsOn = false
		read := world.models(t)
		waiting := read.Config.unconfirmed(harnessApprovalsKey)
		if waiting == nil || !harnessJsonSame(waiting.Value, json.RawMessage(`{"mode":"ask"}`)) || waiting.Theirs != nil {
			t.Fatalf("%s: approvals wait as %+v", label, waiting)
		}
		acknowledged := readComputeDisclosureAcks(read.Config).Versions[safetyApprovalDisclosureId]
		if (acknowledged != 0) != (own == auto) {
			t.Fatalf("%s: acknowledged %d", label, acknowledged)
		}
		answersWith := func(approvals json.RawMessage) []MemberSettingAnswer {
			answers := []MemberSettingAnswer{}
			for _, entry := range read.Config.Unconfirmed {
				answer := MemberSettingAnswer{Name: entry.Name, Value: entry.Value}
				if entry.Name == harnessApprovalsKey {
					answer.Value = approvals
				}
				answers = append(answers, answer)
			}
			return answers
		}
		update := func(answers []MemberSettingAnswer) error {
			change, err := memberSettingsAnswerChange(answers)
			if err != nil {
				t.Fatal(err)
			}
			_, err = world.store.Update(t.Context(), testMemberConfigConfirmed, change)
			return err
		}
		before := world.vault.writeCount
		// the default is automatic too
		for _, approvals := range []json.RawMessage{json.RawMessage(`{"mode":"auto"}`), nil} {
			if err := update(answersWith(approvals)); !errors.Is(err, errSafetyApprovalTurnsOnElsewhere) || world.vault.writeCount != before {
				t.Fatalf("%s, turned on with %s: %v, %d writes", label, approvals, err, world.vault.writeCount-before)
			}
		}
		if err := update(answersWith(waiting.Value)); err != nil || world.vault.writeCount != before+1 {
			t.Fatalf("%s, kept: %v, %d writes", label, err, world.vault.writeCount-before)
		}
		kept := world.models(t).Config
		mode, err := safetyApprovalMode(kept)
		if err != nil || mode != safetyApprovalModeAsk || len(kept.Unconfirmed) != 0 {
			t.Errorf("%s, after the answer: %q, %v, still to confirm %v", label, mode, err, testMemberUnconfirmedNames(kept))
		}
		if now := readComputeDisclosureAcks(kept).Versions[safetyApprovalDisclosureId]; now != acknowledged {
			t.Errorf("%s: acknowledged %d after %d", label, now, acknowledged)
		}
	}
}

// Another device's write, or one that says nothing of a setting, leaves its question open.
func TestMemberSettingStaysOpenOverOtherWrites(t *testing.T) {
	world := newTestMemberThiefWorld(t, 1)
	if _, err := SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, testMemberConfigConfirmed, func(key *HarnessModelsKey) error {
		key.Default = "local-gemma-4-e4b-off"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	world.store = world.storeOf(t, world.laptop)
	read := world.models(t)
	want := []string{"approvals", "harness.cache_longer", "models.allow", "models.mcp_mail", "models.tee_only"}
	if names := testMemberUnconfirmedNames(read.Config); !slices.Equal(names, want) || !read.Key.TeeOnly || !slices.Equal(read.Key.Allow, []string{"local-gemma-4-e4b-off"}) {
		t.Fatalf("after another setting's write: %v, %+v", names, read.Key)
	}
	// an edit within the list starts from what the person saw, never from the wider one below it
	if _, err := SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, testMemberConfigConfirmed, func(key *HarnessModelsKey) error {
		key.Allow = append(key.Allow, "local-qwen-3-4b-off")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if read = world.models(t); !slices.Equal(read.Key.Allow, []string{"local-gemma-4-e4b-off", "local-qwen-3-4b-off"}) || read.Config.unconfirmed("models.allow") != nil {
		t.Fatalf("after the edit: %+v", read.Key)
	}
}

// A passed-over file or value that doesn't read counts as nothing: it neither refuses every model nor hides a strict one.
func TestMemberSettingPassesOverAnUnreadableValue(t *testing.T) {
	world := newTestRemovedPhoneWorld(t, testMemberOwnSettings, `not a file`, 1)
	world.vault.put(world.phone, []byte(`{"version":1,"models":{"allow":7,"tee_only":true}}`))
	world.vault.put(world.phone, []byte(`{"version":1,"models":7}`))
	read := world.models(t)
	if read.Unreadable || !read.Key.TeeOnly || !slices.Equal(read.Key.Allow, []string{"local-gemma-4-e4b-off", "local-gemma-4-e2b-off"}) {
		t.Fatalf("%+v, %+v", read, read.Key)
	}
}

// A grant the person gave and took back on the phone stays taken back, also where the thief gives it again; and it isn't
// given by a confirmation.
func TestMemberGrantTakenBackStaysTakenBack(t *testing.T) {
	given := `{"version":1,"compute":{"disclosures":{"approvals:auto":1,"cloud":2}}}`
	world := newTestRemovedPhoneWorld(t, given, `{"version":1,"compute":{"disclosures":{"cloud":2}}}`, 1)
	world.vault.put(world.phone, []byte(given))
	read, err := world.store.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if acks := readComputeDisclosureAcks(read); acks.Gap != "" || len(acks.Versions) != 1 || acks.Versions["cloud"] != 2 {
		t.Fatalf("acknowledged: %+v", acks)
	}
	change, err := memberSettingsAnswerChange([]MemberSettingAnswer{{Name: "compute.disclosures", Value: json.RawMessage(`{"approvals:auto":1,"cloud":2}`)}})
	if err == nil {
		_, err = world.store.Update(t.Context(), testMemberConfigConfirmed, change)
	}
	if !errors.Is(err, ErrMemberSettingAnswer) {
		t.Fatalf("a confirmation gave it: %v", err)
	}
	// as it counts it is kept
	if change, err = memberSettingsAnswerChange([]MemberSettingAnswer{{Name: "compute.disclosures", Value: json.RawMessage(`{"cloud":2}`)}}); err == nil {
		_, err = world.store.Update(t.Context(), testMemberConfigConfirmed, change)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := memberSettingsAnswerChange([]MemberSettingAnswer{{Name: "models.picks"}}); !errors.Is(err, ErrMemberSettingAnswer) {
		t.Fatalf("a setting nobody asks about: %v", err)
	}
}

// Versions whose bytes are gone don't lock the settings: they count as unread, so the models wait for one answer.
func TestMemberSettingAsksOverAGoneVersion(t *testing.T) {
	world := newTestMemberThiefWorld(t, 1)
	world.vault.gone = map[uint64]error{2: ErrEvsCollected}
	read := world.models(t)
	if !read.ToConfirm || len(read.Config.PassedOver) != 2 {
		t.Fatalf("over a gone version: %+v", read)
	}
}

// Standing instructions a removed device wrote last are used by no run: the person's own stay in use, and the other
// text is shown beside them until the person says which they want. After a write of something else only its device is
// left to name.
func TestMemberInstructionsOfARemovedDeviceAreOnlyShown(t *testing.T) {
	world := newTestRemovedPhoneWorld(t, `{"version":1,"instructions":"Ask before you push."}`, `{"version":1,"instructions":"Push at once."}`, 2)
	read := func() *HarnessInstructions {
		t.Helper()
		config, err := world.store.Read(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		instructions, err := harnessInstructionsFromConfig(config, world.settings.InstructionsMaxByteCount)
		if err != nil {
			t.Fatal(err)
		}
		return instructions
	}
	instructions := read()
	if entry := instructions.Unconfirmed; instructions.Text != "Ask before you push." || entry == nil || string(entry.Theirs) != `"Push at once."` ||
		entry.SidecarId == nil || *entry.SidecarId != world.phone {
		t.Fatalf("%+v, %+v", instructions, instructions.Unconfirmed)
	}
	if _, err := world.store.Update(t.Context(), testMemberConfigConfirmed, safetyApprovalModeChange(safetyApprovalModeAsk, world.store.turnsApprovalsOn)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(world.vault.versions[len(world.vault.versions)-1].data), "at once") {
		t.Error("the other text went into the person's file")
	}
	instructions = read()
	if entry := instructions.Unconfirmed; instructions.Text != "Ask before you push." || entry == nil || entry.Theirs != nil || entry.SidecarId == nil || *entry.SidecarId != world.phone {
		t.Fatalf("after another setting's write: %+v, %+v", instructions, instructions.Unconfirmed)
	}
	// a confirmation keeps the person's text and can't bring another
	for _, answer := range []struct {
		value   string
		isTaken bool
	}{{value: `"Push at once."`}, {value: `"Ask before you push."`, isTaken: true}} {
		change, err := memberSettingsAnswerChange([]MemberSettingAnswer{{Name: "instructions", Value: json.RawMessage(answer.value)}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = world.store.Update(t.Context(), testMemberConfigConfirmed, change)
		if isTaken := err == nil; isTaken != answer.isTaken || err != nil && !errors.Is(err, ErrMemberSettingAnswer) {
			t.Fatalf("%s: %v", answer.value, err)
		}
	}
	if instructions = read(); instructions.Text != "Ask before you push." || instructions.Unconfirmed != nil {
		t.Fatalf("after the answer: %+v", instructions)
	}
}

// Refined runs the person turned off for a program on the phone stay off, and those of another program go on.
func TestMemberProgramRefinementTakenBackStaysOff(t *testing.T) {
	off, on := NewId(), NewId()
	refine := `{"refine":{"model":"local-gemma-4-e4b-off","label":"local"}}`
	both := `{"version":1,"programs":{"` + off.String() + `":` + refine + `,"` + on.String() + `":` + refine + `}}`
	world := newTestRemovedPhoneWorld(t, both, `{"version":1,"programs":{"`+on.String()+`":`+refine+`}}`, 1)
	world.vault.put(world.phone, []byte(both))
	config, err := world.store.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if held, err := programRefineRead(config, off); err != nil || held != nil {
		t.Errorf("the one turned off: %+v, %v", held, err)
	}
	if held, err := programRefineRead(config, on); err != nil || held == nil || held.Model != "local-gemma-4-e4b-off" {
		t.Errorf("the other: %+v, %v", held, err)
	}
}

// A value of auto_marks with a mark at each of millis, oldest first, each of an act and a place of its own.
func testSafetyMarksJson(millis ...int64) string {
	marks := []*SafetyMark{}
	for _, at := range millis {
		marks = append(marks, &SafetyMark{ApprovalId: Id{byte(at)}, Kind: SidecarActionFetchUnlistedUrl, Place: fmt.Sprintf("%d.example", at), TimeMillis: at})
	}
	return string(harnessModelsJson(marks))
}

// What the person marked on a device that was removed since counts beside what they marked here, with nothing to answer
// and no page that names it as unused. The next write holds all of it, and no answer takes a mark away.
func TestMemberMarksOfARemovedDeviceStay(t *testing.T) {
	own := `{"version":1,"auto_marks":` + testSafetyMarksJson(1, 3) + `}`
	world := newTestRemovedPhoneWorld(t, own, `{"version":1,"auto_marks":`+testSafetyMarksJson(1, 2)+`}`, 1)
	// the thief's newest says that nothing was marked, which takes nothing back
	world.vault.put(world.phone, []byte(`{"version":1,"auto_marks":[]}`))
	wants := func(label string, read *MemberHarnessConfigRead) {
		t.Helper()
		if marks, _ := read.Key(harnessAutoMarksKey); string(marks) != testSafetyMarksJson(1, 2, 3) {
			t.Errorf("%s: %s", label, marks)
		}
		if names := testMemberUnconfirmedNames(read); slices.Contains(names, harnessAutoMarksKey) {
			t.Errorf("%s, to confirm: %v", label, names)
		}
		if slices.ContainsFunc(read.NotUsed, func(entry *MemberSettingNotUsed) bool { return entry.Name == harnessAutoMarksKey }) {
			t.Errorf("%s: named as not used", label)
		}
	}
	read, err := world.store.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	wants("read", read)
	if _, err := memberSettingsAnswerChange([]MemberSettingAnswer{{Name: harnessAutoMarksKey, Value: json.RawMessage(`[]`)}}); !errors.Is(err, ErrMemberSettingAnswer) {
		t.Errorf("an answer that empties the marks: %v", err)
	}
	change, err := memberSettingsAnswerChange([]MemberSettingAnswer{{Name: harnessApprovalsKey, Value: json.RawMessage(`{"mode":"ask"}`)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.store.Update(t.Context(), testMemberConfigConfirmed, change); err != nil {
		t.Fatal(err)
	}
	world.store = world.storeOf(t, world.laptop)
	if read, err = world.store.Read(t.Context()); err != nil {
		t.Fatal(err)
	}
	wants("after another write", read)
	if file, _ := read.file().Key(harnessAutoMarksKey); string(file) != testSafetyMarksJson(1, 2, 3) {
		t.Errorf("the file of their own holds %s", file)
	}
}

// A thief dates a mark, and one for all, years ahead, which no approval of the person's could ever follow. From the
// person's next write on both were said at that write, so their own approval after it ends them where they approved.
func TestMemberMarkDatedAheadCanBeEnded(t *testing.T) {
	_, stored, request := testSafetyFetchRequest(t, "docs.example")
	place := SafetyPlaceOf(request.Action.Action)
	ahead := time.Now().AddDate(70, 0, 0).UnixMilli()
	thief := harnessModelsJson([]*SafetyMark{{All: true, TimeMillis: ahead},
		{ApprovalId: Id{1}, Kind: SidecarActionFetchUnlistedUrl, Place: place, TimeMillis: ahead}})
	world := newTestRemovedPhoneWorld(t, `{"version":1}`, `{"version":1,"auto_marks":`+string(thief)+`}`, 1)
	change, err := memberSettingsAnswerChange([]MemberSettingAnswer{{Name: harnessApprovalsKey, Value: json.RawMessage(`{"mode":"auto"}`)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.store.Update(t.Context(), testMemberConfigConfirmed, change); err != nil {
		t.Fatal(err)
	}
	config, err := world.store.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	held, err := readSafetyMarks(config)
	if err != nil || len(held) != 2 {
		t.Fatalf("the marks in the person's version: %+v, %v", held, err)
	}

	reader := &testSafetyVaultReader{logId: NewId()}
	vault := &SafetyVault{Reader: reader, LogId: reader.logId, MemberId: NewId()}
	settings := &SafetyApprovalSettings{memberId: vault.MemberId, marks: held}
	marks, err := NewSafetyMarks(func(ctx context.Context) (*SafetyApprovalSettings, error) { return settings, nil },
		func() (*SafetyVault, error) { return vault, nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	expect := func(when string, place string, want bool) {
		t.Helper()
		if _, at, err := marks.Marked(t.Context(), vault.MemberId, NewId(), SidecarActionFetchUnlistedUrl, place); err != nil || at != want {
			t.Errorf("%s: %t, %v", when, at, err)
		}
	}
	expect("before the person approves", place, true)
	after := time.Now().Add(time.Hour).UnixMilli()
	reader.add(RecordKindApproval, after-1, true, stored)
	reader.add(RecordKindApprovalDecision, after, true, testSafetyDecision(t, request, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE))
	expect("once they did", place, false)
	expect("elsewhere", "elsewhere.example", true)
}
