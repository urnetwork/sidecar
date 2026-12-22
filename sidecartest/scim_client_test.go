package sidecartest

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// A minimal directory that keeps users and answers as RFC 7644 has it, for the client's own shapes:
// TestE2eOutsidePartiesTeam in server/sidecare2e holds the client to the real routes.
type testScimServer struct {
	stateLock sync.Mutex
	bearer    string
	users     []*ScimUser
	bodies    []string
}

func (self *testScimServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	body, _ := io.ReadAll(r.Body)
	self.bodies = append(self.bodies, string(body))
	write := func(status int, answer any) {
		w.Header().Set("Content-Type", "application/scim+json; charset=utf-8")
		w.WriteHeader(status)
		if answer != nil {
			json.NewEncoder(w).Encode(answer)
		}
	}
	refuse := func(status int, scimType string) {
		write(status, map[string]any{"schemas": []string{scimErrorSchema}, "status": fmt.Sprint(status), "scimType": scimType, "detail": "No."})
	}
	path := strings.TrimPrefix(r.URL.Path, "/scim/v2/network")
	switch {
	case r.Header.Get("Authorization") != "Bearer "+self.bearer:
		refuse(http.StatusUnauthorized, "")
	case path == "/broken":
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<html>")
	case r.Method == http.MethodPost && path == "/Users":
		user := &ScimUser{}
		json.Unmarshal(body, user)
		for _, held := range self.users {
			if held.UserName == user.UserName {
				refuse(http.StatusConflict, "uniqueness")
				return
			}
		}
		user.Id = fmt.Sprintf("user-%d", len(self.users)+1)
		self.users = append(self.users, user)
		write(http.StatusCreated, user)
	case r.Method == http.MethodGet && path == "/Users":
		matched := []*ScimUser{}
		for _, user := range self.users {
			if filter := r.URL.Query().Get("filter"); filter == "" || filter == fmt.Sprintf("userName eq %q", user.UserName) {
				matched = append(matched, user)
			}
		}
		startIndex, count := 0, 0
		fmt.Sscan(r.URL.Query().Get("startIndex"), &startIndex)
		fmt.Sscan(r.URL.Query().Get("count"), &count)
		page := matched[min(startIndex-1, len(matched)):min(startIndex-1+count, len(matched))]
		write(http.StatusOK, map[string]any{"schemas": []string{scimListSchema}, "totalResults": len(matched), "startIndex": startIndex, "itemsPerPage": len(page), "Resources": page})
	default:
		write(http.StatusNoContent, nil)
	}
}

// The client speaks the protocol's shapes, reads every page, words refusals, and shows an old bearer refused.
func TestScimClientSpeaksTheProtocol(t *testing.T) {
	directory := &testScimServer{bearer: "first"}
	settings := DefaultOutsidePartySettings()
	settings.Hosts = []string{"api.example"}
	party, err := NewOutsideParty("scim api", nil, directory, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer party.Close()
	args := &ScimClientArgs{HttpClient: party.HttpClient(), Url: "https://api.example/scim/v2/network", Bearer: "first", Settings: &ScimClientSettings{PageCount: 2, AnswerMaxByteCount: 1 << 16}}
	client := NewScimClient(args)
	for i := range 5 {
		if _, err := client.CreateUser(t.Context(), NewScimUser(fmt.Sprintf("person%d@company.example", i), "Person", "")); err != nil {
			t.Fatal(err)
		}
	}
	if users, err := client.Users(t.Context()); err != nil || len(users) != 5 || users[4].Id != "user-5" {
		t.Fatalf("%d users, %v", len(users), err)
	}
	if user, err := client.FindUser(t.Context(), "person3@company.example"); err != nil || user == nil || user.Id != "user-4" {
		t.Fatalf("found %+v, %v", user, err)
	}
	if user, err := client.FindUser(t.Context(), "nobody@company.example"); err != nil || user != nil {
		t.Fatalf("found %+v, %v", user, err)
	}
	if _, err := client.CreateUser(t.Context(), NewScimUser("person0@company.example", "Person", "")); ScimStatusOf(err) != http.StatusConflict {
		t.Fatalf("a second person0: %v", err)
	}
	if err := client.MoveMember(t.Context(), "user-1", "group-1", "group-2"); err != nil {
		t.Fatal(err)
	}
	moved := directory.bodies[len(directory.bodies)-2:]
	if !strings.Contains(moved[0], `"op":"remove","path":"members[value eq \"user-1\"]"`) || !strings.Contains(moved[1], `"op":"add","path":"members","value":[{"value":"user-1"}]`) {
		t.Fatalf("the move sent %q", moved)
	}
	if err := client.Call(t.Context(), http.MethodGet, "/broken", nil, nil); !errors.Is(err, ErrScimProtocol) {
		t.Fatalf("an answer that is not SCIM: %v", err)
	}

	directory.stateLock.Lock()
	directory.bearer = "second"
	directory.stateLock.Unlock()
	if _, err := client.Users(t.Context()); ScimStatusOf(err) != http.StatusUnauthorized || !errors.Is(err, ErrScimRefused) {
		t.Fatalf("the old bearer: %v", err)
	}
	client.SetBearer("second")
	if _, err := client.Users(t.Context()); err != nil {
		t.Fatal(err)
	}
	calls := client.Calls()
	if first := calls[0]; first.Method != http.MethodPost || first.Path != "/Users" || first.Status != http.StatusCreated {
		t.Fatalf("the first call was kept as %+v", first)
	}
}
