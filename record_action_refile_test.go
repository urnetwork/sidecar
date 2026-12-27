// A version-7 publish, BR5's re-file of one live publication (the owner's answer to
// tls-signin-br5-atomic-refile-action, QD-1867): the builder picks version 7 for an action naming its predecessor and
// publication, every parser holds the version's shape, a reader built before it refuses it whole, and the card shows
// both ids.

package sidecar

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A re-file of testSignInPublishAction's publish under members-device with visitors paying nothing, naming its
// predecessor and publication.
func testRefilePublishAction() *protocol.CanonicalAction {
	action := testSignInPublishAction()
	action.Audience = uint32(protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE)
	action.PredecessorGrantId = bytes.Repeat([]byte{0x52}, 32)
	action.PublishGeneration = bytes.Repeat([]byte{0x47}, 16)
	return action
}

// An action naming a predecessor and a publication builds at version 7 whoever builds it, with its sign-in fields or
// without, round-trips through every parser, passes a server path with both ids, and is refused whole by a reader
// that knows versions 1 to 6; asked at version 6 the builder refuses it.
func TestTlsRefilePublishBuildsAtVersion7(t *testing.T) {
	before := testRecordVersionsKnown(1, canonicalActionVersionVersioning, canonicalActionVersionAccessRequest,
		canonicalActionVersionSealedGrant, canonicalActionVersionCompute, canonicalActionVersionTlsSignIn)
	sets := map[string]func(action *protocol.CanonicalAction){
		"off": func(action *protocol.CanonicalAction) {},
		"ask with open routes": func(action *protocol.CanonicalAction) {
			action.Audience = uint32(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS)
			action.OpenRoutes = true
			action.VisitorPays = uint32(protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK)
		},
		"off, written": func(action *protocol.CanonicalAction) {
			action.VisitorPays = uint32(protocol.AclVisitorPays_ACL_VISITOR_PAYS_OFF)
		},
	}
	for name, set := range sets {
		action := testRefilePublishAction()
		set(action)
		stored, err := NewCanonicalAction(action)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if stored.Action.GetVersion() != canonicalActionVersionTlsRefile || action.GetVersion() != 0 {
			t.Errorf("%s: built at version %d", name, stored.Action.GetVersion())
		}
		parsed, err := ParseStoredCanonicalAction(stored.Bytes)
		if err != nil || !bytes.Equal(parsed.Action.GetPredecessorGrantId(), action.GetPredecessorGrantId()) ||
			!bytes.Equal(parsed.Action.GetPublishGeneration(), action.GetPublishGeneration()) {
			t.Errorf("%s: parses as %v (%v)", name, parsed, err)
		}
		if err := CheckCanonicalActionForServer(stored); err != nil {
			t.Errorf("%s: a server path refuses it: %v", name, err)
		}
		if _, err := parseStoredCanonicalAction(stored.Bytes, before); !errors.Is(err, ErrCanonicalActionVersionUnknown) {
			t.Errorf("%s: a reader that knows versions 1 to 6 answers %v", name, err)
		}
		atSix := proto.Clone(action).(*protocol.CanonicalAction)
		atSix.Version = canonicalActionVersionTlsSignIn
		if _, err := NewCanonicalAction(atSix); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("%s at version 6: %v", name, err)
		}
	}
}

// What every parser refuses of version 7, each from bytes no builder would write: either id at another version,
// version 7 on another kind, a template, an id of the wrong length or missing, no expiry, raw, a field outside the
// publish row, and a sign-in field where §13.7 gives it no meaning.
func TestTlsRefilePublishRefusals(t *testing.T) {
	cases := map[string]func(action *protocol.CanonicalAction){
		"predecessor at version 6": func(action *protocol.CanonicalAction) {
			action.Version = 6
			action.VisitorPays = uint32(protocol.AclVisitorPays_ACL_VISITOR_PAYS_OFF)
			action.PublishGeneration = nil
		},
		"publication at version 1": func(action *protocol.CanonicalAction) { action.Version = 1; action.PredecessorGrantId = nil },
		"another kind": func(action *protocol.CanonicalAction) {
			action.Version = 7
			action.Kind = uint32(SidecarActionListen)
		},
		"a template": func(action *protocol.CanonicalAction) { action.Version = 7; action.Scope = true },
		"a short predecessor": func(action *protocol.CanonicalAction) {
			action.Version = 7
			action.PredecessorGrantId = make([]byte, 16)
		},
		"no predecessor": func(action *protocol.CanonicalAction) { action.Version = 7; action.PredecessorGrantId = nil },
		"a long publication": func(action *protocol.CanonicalAction) {
			action.Version = 7
			action.PublishGeneration = make([]byte, 32)
		},
		"no publication":           func(action *protocol.CanonicalAction) { action.Version = 7; action.PublishGeneration = nil },
		"no expiry":                func(action *protocol.CanonicalAction) { action.Version = 7; action.ExpiresMillis = 0 },
		"a field outside the row":  func(action *protocol.CanonicalAction) { action.Version = 7; action.Preview = "a preview" },
		"an unnamed visitors' pay": func(action *protocol.CanonicalAction) { action.Version = 7; action.VisitorPays = 9 },
		"raw": func(action *protocol.CanonicalAction) {
			action.Version = 7
			action.Audience = uint32(protocol.AclAudience_ACL_AUDIENCE_PUBLIC)
			action.AppMode = uint32(protocol.AclAppMode_ACL_APP_MODE_RAW)
		},
		"visitors pay on public": func(action *protocol.CanonicalAction) {
			action.Version = 7
			action.Audience = uint32(protocol.AclAudience_ACL_AUDIENCE_PUBLIC)
			action.VisitorPays = uint32(protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK)
		},
	}
	for name, change := range cases {
		action := testRefilePublishAction()
		change(action)
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(action)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseStoredCanonicalAction(encoded); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The card of a re-file's request shows its version and both ids in hex, so the approver sees the exact grant the
// approval replaces, and an approver built before version 7 refuses the request whole.
func TestRenderApprovalRequestNamesTheRefilePredecessor(t *testing.T) {
	action := testRefilePublishAction()
	request, err := ParseStoredApprovalRequest(testSignInRenderRequest(t, action))
	if err != nil {
		t.Fatal(err)
	}
	render := RenderApprovalRequest(request)
	fields := map[string]string{}
	for _, field := range render.Fields {
		fields[field.Name] = field.Value
	}
	if fields["predecessor_grant_id"] != hex.EncodeToString(action.GetPredecessorGrantId()) ||
		fields["publish_generation"] != hex.EncodeToString(action.GetPublishGeneration()) {
		t.Errorf("the card shows %v", fields)
	}
	if fields["open_routes"] != "false" || fields["visitor_pays"] != "0 (off)" {
		t.Errorf("the card hides what the re-file clears: %v", fields)
	}
	set := testRefilePublishAction()
	set.Audience, set.OpenRoutes, set.VisitorPays = uint32(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS), true, uint32(protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK)
	setRequest, err := ParseStoredApprovalRequest(testSignInRenderRequest(t, set))
	if err != nil {
		t.Fatal(err)
	}
	if text := RenderApprovalRequest(setRequest).Text(); strings.Count(text, "open_routes: ") != 1 || !strings.Contains(text, "open_routes: true") ||
		strings.Count(text, "visitor_pays: ") != 1 || !strings.Contains(text, "visitor_pays: 2 (ask)") {
		t.Errorf("the card of a re-file that sets both:\n%s", text)
	}
	if render.Version != canonicalActionVersionTlsRefile || render.KindName != "publish" || !render.Whole() {
		t.Errorf("version %d, kind %s, whole %t", render.Version, render.KindName, render.Whole())
	}
	if text := render.Text(); !strings.Contains(text, "predecessor_grant_id: "+hex.EncodeToString(action.GetPredecessorGrantId())) {
		t.Errorf("the printed card lacks the predecessor:\n%s", text)
	}
	before := testRecordVersionsKnown(1, canonicalActionVersionVersioning, canonicalActionVersionAccessRequest,
		canonicalActionVersionSealedGrant, canonicalActionVersionCompute, canonicalActionVersionTlsSignIn)
	if _, err := parseStoredApprovalRequest(testSignInRenderRequest(t, action), before); !errors.Is(err, ErrCanonicalActionVersionUnknown) {
		t.Errorf("a re-file's request at an approver built before version 7: %v", err)
	}
}

// A gate compares a re-file's predecessor with its own request's: the same id passes, another or none differs, and a
// plain publish matches only a request naming none.
func TestSpendGateFieldsCompareTheRefilePredecessor(t *testing.T) {
	action := testRefilePublishAction()
	stored, err := NewCanonicalAction(action)
	if err != nil {
		t.Fatal(err)
	}
	fields := &SpendGateFields{
		Kind: SidecarActionPublish, Host: action.GetHost(), Port: action.GetPort(), Audience: action.GetAudience(),
		ExpiresMillis: action.GetExpiresMillis(), PredecessorGrantId: action.GetPredecessorGrantId(),
	}
	if err := CheckSpendGateFields(stored, fields); err != nil {
		t.Errorf("the same predecessor: %v", err)
	}
	for name, predecessor := range map[string][]byte{"another": bytes.Repeat([]byte{0x53}, 32), "none": nil} {
		changed := *fields
		changed.PredecessorGrantId = predecessor
		if err := CheckSpendGateFields(stored, &changed); err == nil {
			t.Errorf("%s predecessor passed", name)
		}
	}
	plain, err := NewCanonicalAction(testSignInPublishAction())
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckSpendGateFields(plain, fields); err == nil {
		t.Error("a plain publish passed a request naming a predecessor")
	}
}
