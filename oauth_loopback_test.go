//go:build !ios_extension && !sidecar_http && !(js && sidecar_page)

// A desktop sign-in's loopback (DESIGN-COMPUTE §25.5's Desktops row; CONN-M13-05) on computetest.FakeOauthIssuer: bound
// to 127.0.0.1 alone, it takes one request on /cb/<service> and answers a static page with no script, then the port is
// closed; other paths leave it waiting.

package sidecar_test

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The redirect names 127.0.0.1 and the service's path; a favicon's request is answered 404 and not taken; the
// redirect is taken once, answered by the static page with no script and nothing of its query, and the port closes;
// the flow then completes.
func TestConnectLoopbackOneRequestThenClosed(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	ctx := testConnectContext(t)
	flow, err := desktop.Connector.Begin(ctx, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}})
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	loopback := flow.Loopback()
	if loopback == nil {
		t.Fatal("a desktop's flow has no loopback")
	}
	address := loopback.Address()
	if address.Addr().String() != "127.0.0.1" || address.Port() == 0 {
		t.Fatalf("the loopback listens on %s", address)
	}
	if flow.RedirectUri() != "http://"+address.String()+"/cb/google" {
		t.Fatalf("the redirect is %s", flow.RedirectUri())
	}
	// bound to 127.0.0.1 alone: the port answers on no other address of this machine
	if connection, err := net.Dial("tcp6", net.JoinHostPort("::1", strconv.Itoa(int(address.Port())))); err == nil {
		connection.Close()
		t.Fatal("the loopback's port answers on [::1]")
	}

	redirect, err := connect.google.SignIn(ctx, flow.AuthorizationUrl(), &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	// a connection the browser had open already, which outlives the listener
	opened, err := net.Dial("tcp4", address.String())
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	openedReader := bufio.NewReader(opened)
	answered := func(path string) (int, string) {
		t.Helper()
		if _, err := fmt.Fprintf(opened, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", path, address); err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(openedReader, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, string(body)
	}
	if status, _ := answered("/robots.txt"); status != http.StatusNotFound {
		t.Fatalf("another path on the opened connection answered %d", status)
	}
	favicon := *redirect
	favicon.Url = "http://" + address.String() + "/favicon.ico"
	delivery, err := connect.google.Deliver(ctx, &favicon)
	if err != nil || delivery.Status != 404 {
		t.Fatalf("another path: %+v %v", delivery, err)
	}
	delivery, err = connect.google.Deliver(ctx, redirect)
	if err != nil || delivery.Status != 200 {
		t.Fatalf("the redirect: %+v %v", delivery, err)
	}
	if bytes.Contains(bytes.ToLower(delivery.Body), []byte("<script")) || bytes.Contains(delivery.Body, []byte(redirect.Code)) ||
		bytes.Contains(delivery.Body, []byte(redirect.State)) {
		t.Fatal("the page holds a script or reflects the redirect")
	}
	if policy := delivery.Header.Get("Content-Security-Policy"); !strings.Contains(policy, "default-src 'none'") {
		t.Fatalf("the page's content policy is %q", policy)
	}
	if delivery.Header.Get("Cache-Control") != "no-store" || delivery.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("the page's headers: %v", delivery.Header)
	}
	if _, err := connect.google.Deliver(ctx, redirect); err == nil {
		t.Fatal("the port answered a request after the one it took")
	}
	// the opened connection's second redirect is told that the sign-in was used, and is not taken
	status, page := answered("/cb/google?code=another&state=another")
	if status != http.StatusGone || !strings.Contains(page, "This sign-in was already used.") ||
		strings.Contains(page, "another") || strings.Contains(strings.ToLower(page), "<script") {
		t.Fatalf("a second redirect was answered %d %s", status, page)
	}
	if result, err := flow.Wait(ctx); err != nil || result.Entry == nil {
		t.Fatalf("the flow after its one request: %v", err)
	}
	// a flow closed before its redirect leaves nothing listening
	flow, err = desktop.Connector.Begin(ctx, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"}})
	if err != nil {
		t.Fatal(err)
	}
	closedAddress := flow.Loopback().Address()
	flow.Close()
	if connection, err := net.Dial("tcp4", closedAddress.String()); err == nil {
		connection.Close()
		t.Fatal("a closed flow's port still answers")
	}
	if _, err := flow.Wait(ctx); !errors.Is(err, sidecar.ErrConnectFlowSpent) && !errors.Is(err, sidecar.ErrConnectFlowExpired) {
		t.Fatalf("waiting on a closed flow: %v", err)
	}
}
