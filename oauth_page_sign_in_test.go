//go:build !ios_extension && !sidecar_http && !(js && sidecar_page)

package sidecar_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

const (
	testPageReturnHost = "key.ur.example"
	testPageClientId   = "microsoft-page-client"
)

// Microsoft's definition with a client for ur.io's page, whose redirect the fake knows.
func (self *testConnect) withPageClient(t *testing.T, change func(definition map[string]any)) {
	t.Helper()
	redirect := "https://" + testPageReturnHost + "/cb/microsoft"
	if err := self.microsoft.AddClient(&computetest.FakeOauthClientArgs{Id: testPageClientId, Platform: computetest.FakeOauthPlatformAny,
		RedirectUris: []string{redirect}}); err != nil {
		t.Fatal(err)
	}
	definition := self.microsoftDefinition()
	definition["clients"] = append(definition["clients"].([]map[string]any), map[string]any{"platform": "page", "client_id": testPageClientId,
		"redirect": map[string]any{"kind": "page_return", "host": testPageReturnHost, "path": "/cb/microsoft"}})
	if change != nil {
		change(definition)
	}
	self.definitions.set(t, self.googleDefinition(), definition)
}

// A person with nothing but ur.io connects a service there: the answer comes back in the address's fragment, the account it
// names is what they confirm, and only then anything is saved, sealed for their other devices too.
func TestConnectOnPage(t *testing.T) {
	connect := newTestConnect(t, nil)
	connect.withPageClient(t, nil)
	ctx := testConnectContext(t)
	type asked struct {
		save    sidecar.HarnessSave
		facts   []*sidecar.ApprovalLine
		content []byte
	}
	var questions []asked
	answer := error(sidecar.ErrSidecarActPresence)
	page := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformPage,
		ConfirmSave: func(save sidecar.HarnessSave, facts []*sidecar.ApprovalLine, content []byte) error {
			questions = append(questions, asked{save, facts, content})
			return answer
		}})
	begin := func() *sidecar.ConnectFlow {
		t.Helper()
		flow, err := page.Connector.Begin(ctx, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(flow.Close)
		return flow
	}
	signedIn := func(flow *sidecar.ConnectFlow, user string) string {
		t.Helper()
		redirect, err := connect.microsoft.SignIn(ctx, flow.AuthorizationUrl(), &computetest.FakeOauthConsent{User: user})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(redirect.Url, "https://"+testPageReturnHost+"/cb/microsoft#") {
			t.Fatal("the answer isn't in the fragment, where no server reads it", redirect.Url)
		}
		return redirect.Url
	}

	flow := begin()
	if _, err := flow.Complete(ctx, signedIn(flow, testConnectOtherUser)); !errors.Is(err, sidecar.ErrSidecarActPresence) {
		t.Fatal("a sign-in that the person refused was saved", err)
	}
	if entries, err := page.Store.List(ctx); err != nil || len(entries) != 0 {
		t.Fatal("something was kept of it", entries, err)
	}

	answer = nil
	flow = begin()
	result, err := flow.Complete(ctx, signedIn(flow, testConnectUser))
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, question := range questions {
		if question.save != sidecar.HarnessSaveConnection || !json.Valid(question.content) {
			t.Fatal("asked for something else", question.save, string(question.content))
		}
		index := slices.IndexFunc(question.facts, func(line *sidecar.ApprovalLine) bool { return line.Id == sidecar.ApprovalLineAccount })
		if index < 0 {
			t.Fatal("no line names the account", question.facts)
		}
		names = append(names, question.facts[index].Text())
	}
	if len(names) != 2 || names[0] == names[1] || !strings.Contains(names[1], result.Entry.Connection.Account.Name) {
		t.Fatal("the lines don't tell the accounts apart", names)
	}

	token := func(device *sidecar.ConnectDeviceForTest) {
		t.Helper()
		if _, err := device.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: result.Entry.RepoId}); err != nil {
			t.Fatal(err)
		}
	}
	token(page)
	phone := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformIos})
	connect.share(result.Entry.RepoId, page, phone)
	token(phone)
}

// A connection that a computer made is signed in to again on the page, once the person confirmed it.
func TestReconnectOnPage(t *testing.T) {
	connect := newTestConnect(t, nil)
	connect.withPageClient(t, nil)
	ctx := testConnectContext(t)
	desktop := connect.world.Device(nil)
	made, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft",
		Features: []string{"calendar"}}, connect.microsoft, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	words := []string{}
	page := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformPage,
		ConfirmSave: func(save sidecar.HarnessSave, facts []*sidecar.ApprovalLine, content []byte) error {
			words = append(words, string(content))
			return nil
		}})
	flow, err := page.Connector.Begin(ctx, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, Purpose: sidecar.ConnectPurposeReconnect, RepoId: made.Entry.RepoId})
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	redirect, err := connect.microsoft.SignIn(ctx, flow.AuthorizationUrl(), &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := flow.Complete(ctx, redirect.Url); err != nil {
		t.Fatal(err)
	}
	if len(words) != 1 || !strings.Contains(words[0], made.Entry.RepoId.String()) {
		t.Fatal("the person wasn't asked about this connection", words)
	}
	// the page's client is another one: its token stands in the place of the computer's, and both devices have it
	for _, device := range []*sidecar.ConnectDeviceForTest{page, desktop} {
		if _, err := device.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: made.Entry.RepoId}); err != nil {
			t.Fatal(err)
		}
	}
	if entry, err := page.Store.Read(ctx, made.Entry.RepoId); err != nil || len(entry.Connection.Tokens) != 1 || entry.Connection.Tokens[0].ClientId != testPageClientId {
		t.Fatal("the former client's token stands beside the new one", err)
	}
}

// A page client of a service whose tokens differ by platform, or whose redirect is another address, makes no definition;
// a service that is only reached from a device's own address isn't signed in to on the page.
func TestPageClientRules(t *testing.T) {
	connect := newTestConnect(t, nil)
	for name, change := range map[string]func(definition map[string]any, client map[string]any){
		"tokens by platform": func(definition map[string]any, client map[string]any) { definition["binding"] = "per_platform" },
		"another path": func(definition map[string]any, client map[string]any) {
			client["redirect"].(map[string]any)["path"] = "/cb/other"
		},
		"no host": func(definition map[string]any, client map[string]any) {
			delete(client["redirect"].(map[string]any), "host")
		},
		"a scheme": func(definition map[string]any, client map[string]any) {
			client["redirect"].(map[string]any)["scheme"] = "example.ur"
		},
		"another kind": func(definition map[string]any, client map[string]any) {
			client["redirect"].(map[string]any)["kind"] = "loopback"
		},
	} {
		definition := connect.microsoftDefinition()
		client := map[string]any{"platform": "page", "client_id": testPageClientId,
			"redirect": map[string]any{"kind": "page_return", "host": testPageReturnHost, "path": "/cb/microsoft"}}
		change(definition, client)
		definition["clients"] = append(definition["clients"].([]map[string]any), client)
		line, err := json.Marshal([]map[string]any{definition})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sidecar.ParseServiceDefinitions(line, 3, nil); !errors.Is(err, sidecar.ErrServiceDefinition) {
			t.Error(name, "was taken", err)
		}
	}

	connect.withPageClient(t, func(definition map[string]any) { definition["egress"] = "direct" })
	page := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformPage})
	if _, err := page.Connector.Begin(context.Background(), &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft",
		Features: []string{"calendar"}}); !errors.Is(err, sidecar.ErrConnectionService) {
		t.Fatal("a page began a sign-in that it can't finish", err)
	}
}
