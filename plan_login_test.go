//go:build !ios_extension && !sidecar_http

// A plan's login as connection.json holds it (DESIGN-COMPUTE §30.6; PLAN-M12-03): the golden record, the rules a plan's
// record keeps past a service's, and no access token on a service's record.

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The golden login, as testdata/plan/login/chatgpt.json holds it.
func testPlanLoginGolden(t *testing.T) []byte {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("testdata", "plan", "login", "chatgpt.json"))
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// The golden login parses as a connection of kind plan, holds to every rule, and writes back as it reads.
func TestPlanLoginGolden(t *testing.T) {
	content := testPlanLoginGolden(t)
	connection, err := parseConnectionRecord(content)
	if err != nil {
		t.Fatalf("the golden login does not parse: %v", err)
	}
	if err := connection.check(DefaultOauthSettings()); err != nil {
		t.Fatalf("the golden login does not check: %v", err)
	}
	if connection.Kind != ConnectionKindPlan || connection.Plan.Id != PlanIdChatGpt || !connection.planAccessCurrent() ||
		connection.Plan.Egress != ModelEgressDevice || len(connection.SealedSecrets()) != 2 {
		t.Fatalf("the golden login read as %+v", connection)
	}
	if hostId := connection.Plan.HostId(connection.Saved.ConnectedBy); hostId != "00112233445566778899aabbccddeeff" {
		t.Fatalf("the connecting device's host id read as %q", hostId)
	}
	written, err := connection.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	compact := &bytes.Buffer{}
	if err := json.Compact(compact, content); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(written, compact.Bytes()) {
		t.Fatalf("the golden login wrote back as\n%s\nnot\n%s", written, compact.Bytes())
	}
}

// One change of the golden login's JSON, which a check refuses.
type testPlanLoginMutation struct {
	name string
	old  string
	new  string
}

// Each rule a plan's login keeps past a service's refuses a record that breaks it, and names no value.
func TestPlanLoginRefusesMalformed(t *testing.T) {
	content := string(testPlanLoginGolden(t))
	for _, mutation := range []testPlanLoginMutation{
		{name: "a feature", old: `"features": []`, new: `"features": [{"name": "calendar", "on": true}]`},
		{name: "service_call", old: `"generic": false`, new: `"generic": true`},
		{name: "a service's egress", old: `"egress": "",`, new: `"egress": "auto",`},
		{name: "a desktop token", old: `"platform": "any",
      "client_id"`, new: `"platform": "desktop",
      "client_id"`},
		{name: "another plan's service", old: `"service": {"id": "chatgpt"`, new: `"service": {"id": "grok"`},
		{name: "another label", old: `"label": "chatgpt"`, new: `"label": "personal"`},
		{name: "an unknown plan", old: `"plan": {
    "id": "chatgpt"`, new: `"plan": {
    "id": "claude"`},
		{name: "an access token past its renewal token", old: `"access_generation": 2`, new: `"access_generation": 3`},
		{name: "an access token without its expiry", old: `"access_expires_ms": 1790003600000`, new: `"access_expires_ms": 0`},
		{name: "an access token under the renewal token's purpose", old: `"connection/access_token/`, new: `"connection/refresh_token/`},
		{name: "a host id not hex", old: `00112233445566778899aabbccddeeff`, new: `0011223344556677889-aabbccddeeff`},
		{name: "a device's host id twice", old: `"0198a1b2-0000-7000-8000-000000000002", "host_id"`, new: `"0198a1b2-0000-7000-8000-000000000001", "host_id"`},
		{name: "a limit's end while active", old: `"egress": "device"`, new: `"egress": "device", "limited_until_ms": 1790007200000`},
		{name: "limited with no end", old: `"state": "active"`, new: `"state": "limited"`},
		{name: "suspended, a service's state", old: `"state": "active"`, new: `"state": "suspended", "reason": "client_refused"`},
		{name: "off without its reason", old: `"state": "active"`, new: `"state": "off"`},
		{name: "an exit this build does not read", old: `"egress": "device"`, new: `"egress": "elsewhere"`},
		{name: "a kind this build does not read", old: `"kind": "plan"`, new: `"kind": "vault"`},
	} {
		if !strings.Contains(content, mutation.old) {
			t.Fatalf("%s: the golden login holds no %q", mutation.name, mutation.old)
		}
		mutated := []byte(strings.Replace(content, mutation.old, mutation.new, 1))
		connection, err := parseConnectionRecord(mutated)
		if err == nil {
			err = connection.check(DefaultOauthSettings())
		}
		if !errors.Is(err, ErrConnectionInvalid) {
			t.Errorf("%s: the check answered %v", mutation.name, err)
			continue
		}
		if strings.Contains(err.Error(), "synthetic") || strings.Contains(err.Error(), "example") {
			t.Errorf("%s: the refusal names a value: %v", mutation.name, err)
		}
	}
	// a plan turned off for its tier keeps its reason, and a limited one its end
	for _, state := range []testPlanLoginMutation{
		{name: "off", old: `"state": "active"`, new: `"state": "off", "reason": "not_allowed"`},
		{name: "rejected", old: `"state": "active"`, new: `"state": "rejected", "reason": "refresh_lost"`},
	} {
		connection, err := parseConnectionRecord([]byte(strings.Replace(content, state.old, state.new, 1)))
		if err == nil {
			err = connection.check(DefaultOauthSettings())
		}
		if err != nil {
			t.Errorf("%s: %v", state.name, err)
		}
	}
}

// Q-CONN-4 stays for every service: a service's record that holds a plan's members, and so an access token, is
// refused, as is a service in a plan's state; the store's write refuses it before anything lands.
func TestServiceAccessTokenStillNeverWritten(t *testing.T) {
	content := string(testPlanLoginGolden(t))
	service := strings.Replace(content, `"kind": "plan",`, ``, 1)
	if _, err := parseConnectionRecord([]byte(service)); !errors.Is(err, ErrConnectionInvalid) {
		t.Fatalf("a service's record with an access token parsed: %v", err)
	}
	_, _, _, desktop := newTestConnectionWorld(t)
	ctx := t.Context()
	entry, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "personal", []byte("a refresh token")))
	if err != nil {
		t.Fatal(err)
	}
	limited := entry.Connection.Clone()
	limited.State = ConnectionStateLimited
	if err := limited.check(desktop.store.settings); !errors.Is(err, ErrConnectionInvalid) {
		t.Fatalf("a service in a plan's state checked: %v", err)
	}
	if _, err := desktop.store.Update(ctx, entry.RepoId, func(connection *Connection) (*Connection, error) {
		connection.Plan = &PlanLogin{Id: PlanIdChatGpt, Hosts: []*PlanHost{}, Egress: ModelEgressDevice,
			AccessToken: &DeviceSealedSecret{Purpose: PlanAccessTokenPurpose("client"), Platform: DeviceSealPlatformAny, Entries: []*DeviceSealEntry{}}}
		return connection, nil
	}); !errors.Is(err, ErrConnectionInvalid) {
		t.Fatalf("an access token written on a service's connection: %v", err)
	}
	if strings.Contains(string(desktop.world.file(entry.RepoId, connectionFileName)), "access_token") {
		t.Fatal("a service's record holds an access token")
	}
}
