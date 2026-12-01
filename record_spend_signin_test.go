//go:build !ios_extension

// §16.6's gate clause on a publish's sign-in fields (owner decisions 811, 812; QD-1510): the request's open routes and
// visitors-pay mode equal the action's, an action that sets neither matching only false and off.

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// CheckSpendGateFields' publish case compares open_routes and visitor_pays as it compares the audience: a version-6
// action matches a request naming its fields; an action that sets neither matches only a request with neither, off
// written as 0 or as AclVisitorPays' off alike; and either field differing is refused as a gate field.
func TestSpendGateFieldsCompareThePublishSignInFields(t *testing.T) {
	action := func(openRoutes bool, visitorPays protocol.AclVisitorPays) *StoredCanonicalAction {
		version := uint32(1)
		if openRoutes || visitorPays != protocol.AclVisitorPays_ACL_VISITOR_PAYS_UNSPECIFIED {
			version = canonicalActionVersionTlsSignIn
		}
		stored, err := ParseStoredCanonicalAction(testConfigMarshal(t, &protocol.CanonicalAction{
			Kind: uint32(SidecarActionPublish), Version: version, Host: "app.example", Port: 443,
			Audience: uint32(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS), ExpiresMillis: 1_900_000_000_000,
			AppMode: uint32(protocol.AclAppMode_ACL_APP_MODE_HTTP), OpenRoutes: openRoutes, VisitorPays: uint32(visitorPays),
		}))
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	fields := func(openRoutes bool, visitorPays protocol.AclVisitorPays) *SpendGateFields {
		return &SpendGateFields{
			Kind: SidecarActionPublish, Host: "app.example", Port: 443, Audience: uint32(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS),
			ExpiresMillis: 1_900_000_000_000, OpenRoutes: openRoutes, VisitorPays: uint32(visitorPays),
		}
	}
	unspecified, off := protocol.AclVisitorPays_ACL_VISITOR_PAYS_UNSPECIFIED, protocol.AclVisitorPays_ACL_VISITOR_PAYS_OFF
	ask, required := protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK, protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED
	cases := []struct {
		name    string
		action  *StoredCanonicalAction
		fields  *SpendGateFields
		refusal SpendRefusalCode
	}{
		{name: "the same fields", action: action(true, ask), fields: fields(true, ask)},
		{name: "neither, against a request with neither", action: action(false, unspecified), fields: fields(false, unspecified)},
		{name: "neither, against a request writing off", action: action(false, unspecified), fields: fields(false, off)},
		{name: "off written, against a request with none", action: action(false, off), fields: fields(false, unspecified)},
		{name: "neither, against a request opening routes", action: action(false, unspecified), fields: fields(true, unspecified), refusal: SpendRefusalGateField},
		{name: "neither, against a request asking visitors to pay", action: action(false, unspecified), fields: fields(false, ask), refusal: SpendRefusalGateField},
		{name: "open routes, against a request with none", action: action(true, ask), fields: fields(false, ask), refusal: SpendRefusalGateField},
		{name: "another visitors-pay mode", action: action(true, ask), fields: fields(true, required), refusal: SpendRefusalGateField},
		{name: "visitors paying, against a request with them off", action: action(false, required), fields: fields(false, off), refusal: SpendRefusalGateField},
	}
	for _, c := range cases {
		testSpendExpect(t, c.name, CheckSpendGateFields(c.action, c.fields), c.refusal)
	}
}
