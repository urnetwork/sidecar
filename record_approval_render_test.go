//go:build !ios_extension

// What an approver's device shows of a version-6 publish (owner decisions 811, 812; QD-1510): its open routes and its
// visitors-pay mode as fields of their own, the mode and owner decision 811's audiences by name beside their numbers,
// so a person approves exactly what the front will enforce; and an approver built before version 6 refuses the request
// whole rather than show a card without them (D-MCP-17).

package sidecar

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The stored request for action, a fixed approval and requester's, as the requester's daemon files it.
func testSignInRenderRequest(t *testing.T, action *protocol.CanonicalAction) []byte {
	t.Helper()
	stored := buildTestAction(t, action)
	approvalId := Id(bytes.Repeat([]byte{0x52}, 16))
	payloadSha256 := stored.PayloadSha256()
	actionId := stored.ActionId(approvalId)
	requestBytes, err := proto.Marshal(&protocol.ApprovalRequest{
		ApprovalId: approvalId.Bytes(), ActionId: actionId[:], CanonicalAction: stored.Bytes, PayloadSha256: payloadSha256[:],
		Risk: uint32(SidecarRiskNormal), RequesterSidecarId: bytes.Repeat([]byte{0x47}, 16), NotAfterMillis: 1762387200000, Version: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	return requestBytes
}

// A version-6 publish's card names its audience, open routes and visitors-pay mode, each by name, and shows the action
// whole, so the device may approve it.
func TestRenderApprovalRequestNamesThePublishSignInFields(t *testing.T) {
	cases := []struct {
		audience    protocol.AclAudience
		visitorPays protocol.AclVisitorPays
		openRoutes  bool
		want        map[string]string
	}{
		{
			audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, visitorPays: protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED, openRoutes: true,
			want: map[string]string{"audience": "5 (accounts)", "open_routes": "true", "visitor_pays": "3 (required)"},
		},
		{
			audience: protocol.AclAudience_ACL_AUDIENCE_INVITED, visitorPays: protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK,
			want: map[string]string{"audience": "6 (invited)", "visitor_pays": "2 (ask)"},
		},
	}
	for _, c := range cases {
		action := testSignInPublishAction()
		action.Audience, action.OpenRoutes, action.VisitorPays = uint32(c.audience), c.openRoutes, uint32(c.visitorPays)
		request, err := ParseStoredApprovalRequest(testSignInRenderRequest(t, action))
		if err != nil {
			t.Fatal(err)
		}
		render := RenderApprovalRequest(request)
		fields := map[string]string{}
		for _, field := range render.Fields {
			fields[field.Name] = field.Value
		}
		for name, value := range c.want {
			if fields[name] != value {
				t.Errorf("%s: %s shows %q, want %q", c.audience, name, fields[name], value)
			}
		}
		if _, shown := fields["open_routes"]; shown != c.openRoutes {
			t.Errorf("%s: open_routes shown %t", c.audience, shown)
		}
		if render.Version != canonicalActionVersionTlsSignIn || render.KindName != "publish" || !render.Whole() || render.Compute != nil {
			t.Errorf("%s: version %d, kind %s, whole %t", c.audience, render.Version, render.KindName, render.Whole())
		}
		if text := render.Text(); !strings.Contains(text, "visitor_pays: "+c.want["visitor_pays"]) {
			t.Errorf("%s: the printed card lacks its visitors-pay mode:\n%s", c.audience, text)
		}
	}
}

// An approver whose build knows versions 1 to 5 refuses a version-6 publish's request whole, as unknown, and still
// shows a publish that sets neither field, which keeps version 1.
func TestApproverBuiltBeforeVersion6RefusesASignInPublish(t *testing.T) {
	before := testRecordVersionsKnown(1, canonicalActionVersionVersioning, canonicalActionVersionAccessRequest,
		canonicalActionVersionSealedGrant, canonicalActionVersionCompute)
	action := testSignInPublishAction()
	action.VisitorPays = uint32(protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK)
	if _, err := parseStoredApprovalRequest(testSignInRenderRequest(t, action), before); !errors.Is(err, ErrCanonicalActionVersionUnknown) {
		t.Errorf("a version-6 publish's request at an approver built before it: %v", err)
	}
	plain, err := parseStoredApprovalRequest(testSignInRenderRequest(t, testSignInPublishAction()), before)
	if err != nil {
		t.Fatal(err)
	}
	if render := RenderApprovalRequest(plain); render.Version != 1 || !render.Whole() {
		t.Errorf("a publish setting neither field: version %d, whole %t", render.Version, render.Whole())
	}
}
