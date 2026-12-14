// FakeSocketGate's publish grant with a sign-in endpoint's fields (tls-signin-grants; QD-1510).

package sidecartest

import (
	"bytes"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/socketsservice"
)

// The fake gate's publish grant answers the open routes and visitors-pay mode the test states (owner decisions 811,
// 812), off for unspecified as §13.7 reads it, beside owner decision 811's audiences, so a sockets test can state the
// grant a sign-in endpoint stands on.
func TestFakeSocketGatePublishGrantCarriesTheSignInFields(t *testing.T) {
	gate := NewFakeSocketGate(nil, nil)
	networkId := connect.NewId()
	gate.AllowPublish(networkId, []byte("tls/443/shop"), FakeSocketGrant{
		GrantId: []byte("grant shop"), Audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, OpenRoutes: true,
		VisitorPays: protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED,
	})
	gate.AllowPublish(networkId, []byte("tls/443/club"), FakeSocketGrant{GrantId: []byte("grant club"), Audience: protocol.AclAudience_ACL_AUDIENCE_INVITED})
	gate.Load(networkId)
	view, err := gate.View(networkId)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	shop := view.PublishGrant(&socketsservice.SocketGateRequest{NetworkId: networkId, Name: "tls/443/shop"}, "http", now)
	if shop == nil || shop.Audience != protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS || !shop.OpenRoutes ||
		shop.VisitorPays != protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED || !bytes.Equal(shop.GrantIds[0], []byte("grant shop")) {
		t.Errorf("shop: %+v", shop)
	}
	club := view.PublishGrant(&socketsservice.SocketGateRequest{NetworkId: networkId, Name: "tls/443/club"}, "http", now)
	if club == nil || club.Audience != protocol.AclAudience_ACL_AUDIENCE_INVITED || club.OpenRoutes ||
		club.VisitorPays != protocol.AclVisitorPays_ACL_VISITOR_PAYS_OFF || club.AppMode != protocol.AclAppMode_ACL_APP_MODE_HTTP {
		t.Errorf("club: %+v", club)
	}
}
