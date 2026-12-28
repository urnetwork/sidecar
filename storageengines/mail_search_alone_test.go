//go:build !js && !ios && !android && !sdk_mobile_bind

package storageengines

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A Community network's only device, whose mail has no search index: a word of a received message's subject is found by the
// app's search and by ur's, one that stands only deep in the text is found by neither, and each says what it left out. What
// is in Trash is found by neither, and a search of everything says that mail isn't in it.
func TestMailAloneIsSearchedWithoutAnIndex(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 9*time.Minute)
	defer cancel()
	// it outlives ctx, so that a wait that ran out can say where the device stands
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	networkId := sidecar.NewId()
	api.SetPersonalOwner(networkId, sidecar.NewId())
	api.ServeService("dns", http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.URL.Path != sidecar.DnsZonePath {
			http.NotFound(writer, request)
			return
		}
		json.NewEncoder(writer).Encode(&sidecar.DnsZone{NetworkId: networkId, Label: "abcdefghij", Root: "users.example"})
	}))
	stopTime := passTestTimeAt(ctx, net, restoreTestSecond)
	defer func() { stopTime() }()

	island := newTestIsland(t, ctx, net, networkId, "alone")
	island.startNetwork()
	mail := island.mail()
	// one of its three is put in Trash
	island.receiveMail(mail)
	addresses, err := mail.Aliases(ctx)
	if err != nil || len(addresses) != 1 {
		t.Fatalf("the addresses: %d, %v", len(addresses), err)
	}
	address := addresses[0]
	message := "From: " + address.Address + "\r\nTo: " + address.Address + "\r\nMIME-Version: 1.0\r\nSubject: Ferry timetable\r\nContent-Type: text/plain\r\n\r\n" +
		strings.Repeat("The boat goes every hour.\r\n", 40) + "Bring the marmalade.\r\n"
	plaintext, err := sidecar.MailSameNetworkDeposit([]byte(message), address.Address, []string{address.Address})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := island.evs().Repo(address.MailboxRepoId).Deposit(ctx, &sidecar.EvsDepositArgs{Body: bytes.NewReader(plaintext), Size: int64(len(plaintext))}); err != nil {
		t.Fatalf("the message's delivery: %v", err)
	}
	island.until("the message is in", func() bool {
		page, err := mail.ListSelected(ctx, nil, &sidecar.MailListArgs{Folder: sidecar.MailFolderInbox, Limit: 100})
		island.lastErr = err
		return err == nil && slices.ContainsFunc(page.Messages, func(message *sidecar.MailInboxMessage) bool { return message.Subject == "Ferry timetable" })
	})

	// a search has its time by the same clock, so it now goes as a person's does
	stopTime()
	stopTime = passTestTimeAt(ctx, net, time.Second)

	var search *sidecar.DaemonMethod
	for _, method := range sidecar.DaemonSearchMethods(&sidecar.DaemonSearchBackends{
		Secret: func(*sidecar.Sidecar) (func(text []byte) bool, error) { return func([]byte) bool { return false }, nil },
	}) {
		if method.Name == sidecar.DaemonMethodSearch {
			search = method
		}
	}
	ask := func(params map[string]any) *sidecar.SearchToolResult {
		t.Helper()
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := search.Handler(ctx, &sidecar.DaemonCall{
			Params: encoded, NetworkId: networkId, Sidecar: island.running, Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: int64(os.Getpid())},
		})
		if err != nil {
			t.Fatalf("%v: %v", params, err)
		}
		return answer.(*sidecar.SearchToolResult)
	}
	byStart := sidecar.SearchLeftOut{Text: true}
	for text, want := range map[string]int{"timetable": 1, "marmalade": 0, "Trash": 0} {
		// the app's search
		found, err := mail.Find(ctx, &sidecar.MailFindArgs{Text: text})
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		if len(found.Hits) != want || want == 1 && found.Hits[0].Subject != "Ferry timetable" {
			t.Errorf("%s: the app finds %d messages", text, len(found.Hits))
		}
		if !found.Limited || found.LeftOut == nil || *found.LeftOut != byStart {
			t.Errorf("%s: the app says that it left out %+v", text, found.LeftOut)
		}
		// as ur mail search asks
		result := ask(map[string]any{"mail": true, "query": text, "untrusted": "include", "latest": true, "wait_ms": 20000, "filters": map[string]any{"path_prefix": "m/"}})
		if len(result.Hits) != want || want == 1 && (result.Hits[0].Doc.Type != "message" || !strings.HasPrefix(result.Hits[0].Fields["path"], "m/")) || !result.Status.Complete {
			t.Errorf("%s: ur finds %d messages, complete %t", text, len(result.Hits), result.Status.Complete)
		}
		var leftOut *sidecar.SearchLeftOut
		for _, coverage := range result.Coverage {
			leftOut = leftOut.With(coverage.LeftOut)
		}
		if leftOut == nil || *leftOut != byStart {
			t.Errorf("%s: ur says that it left out %+v", text, leftOut)
		}
	}
	// a search of everything names mail among what it left out
	result := ask(map[string]any{"query": "timetable", "scope": "network", "untrusted": "include"})
	if len(result.Hits) != 0 || !slices.ContainsFunc(result.Coverage, func(coverage *sidecar.SearchToolCoverage) bool {
		return coverage.Mail && coverage.State == sidecar.SearchExcludedUnbuilt && coverage.LeftOut == nil
	}) {
		t.Errorf("a search of everything: %d hits, %+v", len(result.Hits), result.Coverage)
	}
}
