//go:build pagestack_member && !js && !sidecar_http && !ios_extension

package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// The companion of a browser that is its network's first device (START-1, owner decision 1148): the services have an empty
// network and its owner's sign-in, and no other device, so nothing here signs a record.
func TestStagedFirstBrowserServices(t *testing.T) {
	ready := os.Getenv("PAGESTACK_MEMBER_READY")
	if ready == "" {
		t.Skip("started by the signed browser fixture")
	}
	ctx := t.Context()
	world, domain, servicePush := newStagedBrowserWorld(t)
	api, err := world.Api()
	if err != nil {
		t.Fatal(err)
	}
	engineSettings := enginenet.DefaultEnginesSettings()
	engineSettings.FollowBeforeExchange = true
	engines := enginenet.NewEngines(t, world, engineSettings)
	network, member := sidecar.NewId(), sidecar.NewId()
	api.SetPersonalOwner(network, member)
	engines.OpenNetwork(network)
	tier := "pro"
	if os.Getenv("PAGESTACK_FIRST_TIER") != "" {
		tier = os.Getenv("PAGESTACK_FIRST_TIER")
	}
	world.Fakes().Quota.SetLimits(connect.Id(network), &sidecar.QuotaLimits{
		Tier: tier, Limits: map[string]int64{"evs_read_receipts_per_repo_day": 256},
	})
	if tier == "free" {
		// the network's log is in the browser's own store, and its devices find each other's by the sockets service,
		// which a restore asks before it ends the lost devices' sign-ins: nobody else serves this network's store
		api.SetLocalStore(network, true)
		api.ServeService("sockets", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "POST" || r.URL.Path != "/socket/listeners" {
				http.NotFound(w, r)
				return
			}
			stagedBrowserReply(w, &sidecar.SocketListenersResult{Listeners: []*sidecar.SocketListenersEntry{}})
		}))
	}
	push, err := world.HintWriter()
	if err != nil {
		t.Fatal(err)
	}
	servicePush.forward(t, func(ctx context.Context, clientId connect.Id, hint *sidecar.ClientHint) error {
		_, err := push.HintClient(ctx, clientId, hint)
		return err
	}, func(connect.Id, *sidecar.ClientHint) bool { return false })

	services := newStagedBrowserServices(world, api, domain, network, member, sidecar.Id{})
	services.answered = func(request *http.Request, status int) {
		if status/100 != 2 || request.Method != "POST" {
			return
		}
		switch request.URL.Path {
		case "/sidecar/bind":
			// the service tells a sidecar's news to the client it is bound to
			if _, clientId, sidecarId, ok := api.TokenClient(strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer ")); ok && sidecarId != (sidecar.Id{}) {
				servicePush.BindSidecar(connect.Id(sidecarId), connect.Id(clientId))
			}
		case "/network/config/projection", "/network/config/delta":
			// as the team publisher does: the gate and the browser hear of the log's tip
			syncCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			if err := engines.Sync(syncCtx, network); err != nil {
				t.Errorf("gate sync: %v", err)
				return
			}
			tip, err := api.Tip(syncCtx, network)
			if err != nil || tip == nil {
				t.Errorf("the log's tip: %v", err)
				return
			}
			_, err = push.HintClient(syncCtx, connect.Id(services.browser()), &sidecar.ClientHint{Topic: sidecar.PushTopicTeam, Version: tip.GetVersion()})
			if err != nil {
				t.Errorf("team hint: %v", err)
			}
		}
	}
	finish := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		services.advance()
		if r.Method == "POST" {
			switch r.URL.Path {
			case "/finish":
				select {
				case finish <- struct{}{}:
				default:
				}
				return
			case "/again":
				stagedBrowserReply(w, map[string]string{"code": services.again()})
				return
			case "/pass":
				timeout, err := time.ParseDuration(r.URL.Query().Get("timeout"))
				if err != nil || timeout <= 0 {
					w.WriteHeader(400)
					return
				}
				services.pass(timeout)
				return
			}
		}
		services.serve(w, r)
	}))
	t.Cleanup(func() {
		server.CloseClientConnections()
		server.Close()
	})
	info, err := json.Marshal(map[string]string{"backend": server.URL, "network": network.String(), "member": member.String(), "code": services.code})
	if err != nil {
		t.Fatal(err)
	}
	stagedBrowserReady(t, ready, info)
	select {
	case <-ctx.Done():
		t.Fatalf("fixture canceled: %v", ctx.Err())
	case <-finish:
	}
	// the network's one device is the browser: its log stands, and nobody else posted to it
	tip, err := api.Tip(context.WithoutCancel(ctx), network)
	t.Logf("the log's tip at the end: %d, %v", tip.GetVersion(), err)
}
