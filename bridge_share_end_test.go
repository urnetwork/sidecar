//go:build !ios_extension

// A share's end at api beside its end in the log (§8.11, §17.16): the row goes with the act from either side, a row api
// could not be asked to drop is told and dropped when the act is asked again, and an invite nobody took up is its row
// alone.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/netip"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Each side's end takes the share's row from api, and a second end of a share this network no longer has is refused.
func TestEndShareTakesItsRowFromApi(t *testing.T) {
	ctx := context.Background()
	sharing := newTestBridgeShareWorld(t, true)
	invite, filing, _ := sharing.activatedShare()
	ended, err := sharing.filer.EndShare(ctx, sharing.confirmed(), invite.ShareId)
	if err != nil || ended.RowErr != nil || !bytes.Equal(ended.GrantId, filing.GrantId) {
		t.Fatalf("the sharing network's end: %+v, %v", ended, err)
	}
	if sharing.server.row(invite.ShareId) != nil {
		t.Fatal("the sharing network's end left the share's row at api")
	}

	accepting := newTestBridgeShareWorld(t, true)
	code, _, shareId := accepting.invited(testBridgeShareTargets(32, 28))
	if _, err := accepting.filer.AcceptInvite(ctx, accepting.confirmed(), code); err != nil {
		t.Fatal(err)
	}
	ended, err = accepting.filer.EndShare(ctx, accepting.confirmed(), shareId)
	if err != nil || ended.RowErr != nil || ended.ReleasedAliasCount != 2 {
		t.Fatalf("the accepting network's end: %+v, %v", ended, err)
	}
	if accepting.server.row(shareId) != nil {
		t.Fatal("the accepting network's end left the share's row at api")
	}
	if _, err := accepting.filer.EndShare(ctx, accepting.confirmed(), shareId); !errors.Is(err, ErrBridgeFileRefused) {
		t.Fatalf("an end of a share this network no longer has: %v", err)
	}
}

// Where api cannot be asked, the share ends in the log all the same and the answer says that its row stands; the act
// asked again takes the row. A row the other network took first is no failure.
func TestEndShareSaysThatItsRowStands(t *testing.T) {
	ctx := context.Background()
	unreachable := errors.New("api is unreachable")
	sharing := newTestBridgeShareWorld(t, true)
	invite, filing, _ := sharing.activatedShare()
	posted := sharing.api.postCount()
	sharing.server.endErr = unreachable
	ended, err := sharing.filer.EndShare(ctx, sharing.confirmed(), invite.ShareId)
	if err != nil || !errors.Is(ended.RowErr, unreachable) || !bytes.Equal(ended.GrantId, filing.GrantId) {
		t.Fatalf("an end api did not take: %+v, %v", ended, err)
	}
	if types := sharing.api.postedTypes(t); len(types) != posted+1 || types[posted] != bridge.SignedType_SIGNED_GRANT_REVOKE {
		t.Fatalf("an end api did not take posted %v", types)
	}
	sharing.install()
	if ended, err = sharing.filer.EndShare(ctx, sharing.confirmed(), invite.ShareId); err != nil || ended.RowErr != nil || sharing.server.row(invite.ShareId) != nil {
		t.Fatalf("the end asked again: %+v, %v", ended, err)
	}

	// the accepting side holds no alias the second time, and still takes the row
	accepting := newTestBridgeShareWorld(t, true)
	code, _, shareId := accepting.invited(testBridgeShareTargets(32, 28))
	if _, err := accepting.filer.AcceptInvite(ctx, accepting.confirmed(), code); err != nil {
		t.Fatal(err)
	}
	accepting.server.endErr = unreachable
	if ended, err := accepting.filer.EndShare(ctx, accepting.confirmed(), shareId); err != nil || !errors.Is(ended.RowErr, unreachable) || ended.ReleasedAliasCount != 2 {
		t.Fatalf("the accepting network's end api did not take: %+v, %v", ended, err)
	}
	accepting.server.endErr = unreachable
	if _, err := accepting.filer.EndShare(ctx, accepting.confirmed(), shareId); !errors.Is(err, ErrBridgeFileUncertain) || !errors.Is(err, unreachable) {
		t.Fatalf("asked again while api is still unreachable: %v", err)
	}
	if ended, err := accepting.filer.EndShare(ctx, accepting.confirmed(), shareId); err != nil || ended.RowErr != nil || ended.ReleasedAliasCount != 0 || accepting.server.row(shareId) != nil {
		t.Fatalf("the accepting network's end asked again: %+v, %v", ended, err)
	}

	first := newTestBridgeShareWorld(t, true)
	gone, _, _ := first.activatedShare()
	first.server.endErr = &SidecarApiError{Status: http.StatusNotFound}
	if ended, err := first.filer.EndShare(ctx, first.confirmed(), gone.ShareId); err != nil || ended.RowErr != nil {
		t.Fatalf("an end after the other network's: %+v, %v", ended, err)
	}
}

// An invite nobody took up yet, or whose share no admin activated, ends by its row alone: nothing is filed, and its code
// binds nobody after. Another network's share is not this network's to end.
func TestEndShareWithdrawsAnInvite(t *testing.T) {
	ctx := context.Background()
	for _, accepted := range []bool{false, true} {
		world := newTestBridgeShareWorld(t, true)
		world.withSharesRule()
		invite, err := world.filer.Invite(ctx, world.confirmed(), &BridgeShareInviteRequest{Targets: []*BridgeShareTargetRequest{
			{Host: world.hostId, Prefix: netip.MustParsePrefix("192.168.7.0/24")},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if accepted {
			world.completed(invite, 0x8100)
		}
		if _, err := world.filer.EndShare(ctx, world.mcp(), invite.ShareId); !errors.Is(err, ErrBridgeFileRefused) || world.server.row(invite.ShareId) == nil {
			t.Fatalf("accepted %t: an agent's end: %v", accepted, err)
		}
		ended, err := world.filer.EndShare(ctx, world.confirmed(), invite.ShareId)
		if err != nil || ended.RowErr != nil || len(ended.GrantId) != 0 || ended.ReleasedAliasCount != 0 {
			t.Fatalf("accepted %t: the invite's end: %+v, %v", accepted, ended, err)
		}
		if world.server.row(invite.ShareId) != nil || world.api.postCount() != 0 {
			t.Fatalf("accepted %t: the invite's end left its row or filed a statement", accepted)
		}
	}

	stranger := newTestBridgeShareWorld(t, true)
	_, _, foreign := stranger.invited(testBridgeShareTargets(32))
	if _, err := stranger.filer.EndShare(ctx, stranger.confirmed(), foreign); !errors.Is(err, ErrBridgeFileRefused) || stranger.server.row(foreign) == nil {
		t.Fatalf("an end of two other networks' share: %v", err)
	}
}

// DELETE /network/bridge/share/<share_id>: the request, a refusal's status kept for the caller, and an answer about
// another share refused.
func TestSidecarApiEndsABridgeShare(t *testing.T) {
	shareId := NewId()
	transport := answerWith(http.StatusOK, `{"share_id":"`+shareId.String()+`"}`)
	if err := newTestSidecarApi(t, transport).EndBridgeShare(t.Context(), shareId); err != nil {
		t.Fatal(err)
	}
	request, body := transport.onlyRequest(t)
	if request.Method != http.MethodDelete || request.URL.String() != validSidecarSettings().ApiUrl+"/network/bridge/share/"+shareId.String() || len(body) != 0 ||
		request.Header.Get("Authorization") != "Bearer "+testByJwt {
		t.Errorf("request %s %s with %d bytes", request.Method, request.URL, len(body))
	}
	refusal := (*SidecarApiError)(nil)
	if err := newTestSidecarApi(t, answerWith(http.StatusNotFound, `{}`)).EndBridgeShare(t.Context(), shareId); !errors.As(err, &refusal) || refusal.Status != http.StatusNotFound {
		t.Errorf("a share api does not hold: %v", err)
	}
	if err := newTestSidecarApi(t, answerWith(http.StatusOK, `{"share_id":"`+NewId().String()+`"}`)).EndBridgeShare(t.Context(), shareId); !errors.Is(err, ErrSidecarApiReply) {
		t.Errorf("another share's answer: %v", err)
	}
	if err := newTestSidecarApi(t, transport).EndBridgeShare(t.Context(), Id{}); !errors.Is(err, ErrSidecarApiArgs) {
		t.Errorf("no share: %v", err)
	}
}
