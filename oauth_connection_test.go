//go:build !ios_extension && !sidecar_http

// A connection's record (DESIGN-COMPUTE §25.6; CONN-M13-04): Connection v1's goldens (testdata/oauth/connection/), each
// read back to the same bytes and held to the format, a Google connection with a desktop and an iOS token, Microsoft's
// one rotating token with its tenant, a Google connection only an Android phone made with no token, and a person's own
// definition with its client secret and a strict refresh in flight; the keeper's kind keeping every field; and the
// refusals of a record that does not hold to the format.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

var updateConnectionGoldens = flag.Bool("update-connection-goldens", false, "rewrite testdata/oauth/connection/")

// The goldens' directory.
const testConnectionGoldenDirectory = "testdata/oauth/connection"

// Built in, since the page's Worker has no disk to open them from.
//
//go:embed testdata/oauth/definitions
var testConnectionDefinitionFixtures embed.FS

// A definition fixture of testdata/oauth/definitions/, parsed.
func testConnectionDefinition(t testing.TB, id string) *ServiceDefinition {
	t.Helper()
	raw, err := testConnectionDefinitionFixtures.ReadFile("testdata/oauth/definitions/" + id + ".json")
	if err != nil {
		t.Fatal(err)
	}
	definition, err := ParseServiceDefinition(raw, nil)
	if err != nil {
		t.Fatalf("%s: %v", id, err)
	}
	return definition
}

// The synthetic issuer a person's own definition is made for.
const testConnectionOwnIssuer = "https://issuer.own.example"

// A person's own definition, strict without grace, as ServiceDefinitionDiscover makes one from its issuer's OIDC
// discovery, with a revocation endpoint and the offline scope.
func testConnectionOwnDefinition(t testing.TB) *ServiceDefinition {
	t.Helper()
	document, err := json.Marshal(map[string]any{
		"issuer":                           testConnectionOwnIssuer,
		"authorization_endpoint":           testConnectionOwnIssuer + "/authorize",
		"token_endpoint":                   testConnectionOwnIssuer + "/token",
		"revocation_endpoint":              testConnectionOwnIssuer + "/revoke",
		"userinfo_endpoint":                testConnectionOwnIssuer + "/userinfo",
		"code_challenge_methods_supported": []string{"S256"},
		"scopes_supported":                 []string{"openid", "offline_access", "notes.read", "notes.write"},
	})
	if err != nil {
		t.Fatal(err)
	}
	definition, err := ServiceDefinitionDiscover(context.Background(), &ServiceDefinitionDiscoverArgs{
		Issuer:   testConnectionOwnIssuer,
		ClientId: "own-client",
		ApiHosts: []string{"notes.own.example"},
		Scopes:   []string{"notes.read", "notes.write"},
		Fetch: func(ctx context.Context, documentUrl string) ([]byte, error) {
			if documentUrl != testConnectionOwnIssuer+"/.well-known/openid-configuration" {
				return nil, ErrServiceDiscoveryNotFound
			}
			return document, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return definition
}

// A fixed id for the goldens, from label.
func testConnectionGoldenId(label string) Id {
	sum := sha256.Sum256([]byte("connection golden id " + label))
	var id Id
	copy(id[:], sum[:len(id)])
	return id
}

// byteCount bytes from label, standing for a seal or a key's digest in the goldens.
func testConnectionGoldenBytes(label string, byteCount int) []byte {
	out := []byte{}
	for counter := uint32(0); len(out) < byteCount; counter += 1 {
		block := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("connection golden bytes "+label), counter))
		out = append(out, block[:]...)
	}
	return out[:byteCount]
}

// A sealed value standing for one the seal makes, of a value of valueByteCount, with an entry for each holder: what a
// golden holds where a real seal's random encapsulation would change every run.
func testConnectionGoldenSecret(purpose string, platform DeviceSealPlatform, valueByteCount int, holders ...string) *DeviceSealedSecret {
	secret := &DeviceSealedSecret{Purpose: purpose, Platform: platform}
	for _, holder := range holders {
		secret.putEntry(&DeviceSealEntry{
			SidecarId:           testConnectionGoldenId(holder),
			ReaderKeySha256:     strings.Repeat("ab", sha256.Size/2) + strings.Repeat("cd", sha256.Size/2),
			ReaderKeyNotAfterMs: 1_800_000_000_000,
			Sealed:              testConnectionGoldenBytes(purpose+holder, gkmXWingEncapsulationByteCount+valueByteCount+deviceSealTagByteCount),
		})
	}
	return secret
}

// https://<host><path>.
func testConnectionUrl(host string, path string) string {
	return "https://" + host + path
}

// The goldens, by file name, as this build writes them.
func testConnectionGoldens(t testing.TB) map[string]*Connection {
	t.Helper()
	google := testConnectionDefinition(t, "google")
	microsoft := testConnectionDefinition(t, "microsoft")
	own := testConnectionOwnDefinition(t)
	ownJson, err := own.Json()
	if err != nil {
		t.Fatal(err)
	}
	googleScopes := append(slices.Clone(google.Identity.Scopes), google.Feature("calendar").Scopes...)
	googleDesktop := google.Client(ServicePlatformDesktop).ClientId
	googleIos := google.Client(ServicePlatformIos).ClientId
	googleEndpoints := &ServiceEndpoints{
		Authorization: testConnectionUrl(google.Hosts[0], "/o/oauth2/v2/auth"),
		Token:         testConnectionUrl(google.Hosts[1], "/token"),
		Revocation:    google.Revocation.Endpoint,
		Userinfo:      testConnectionUrl(google.Hosts[2], "/v1/userinfo"),
	}
	microsoftScopes := append(slices.Clone(microsoft.Identity.Scopes), microsoft.Offline.Scope)
	microsoftScopes = append(microsoftScopes, microsoft.Feature("calendar").Scopes...)
	microsoftClient := microsoft.Client(ServicePlatformDesktop).ClientId
	microsoftTenant := "11111111-2222-3333-4444-555555555555"
	exit := &ServiceExit{
		ClientId: testConnectionGoldenId("exit"), Country: "NZ", ChosenMs: 1_790_000_000_000,
		Changes: []*ServiceExitChange{{AtMs: 1_790_000_000_000, Reason: ServiceExitReasonUnanswered}},
	}
	saved := &ConnectionSaved{
		ConnectedBy: testConnectionGoldenId("desktop"), ConnectedAtMs: 1_780_000_000_000,
		WrittenBy: testConnectionGoldenId("laptop"), WrittenAtMs: 1_790_000_000_000,
	}
	return map[string]*Connection{
		"google.json": {
			Format:   connectionFormat,
			Label:    "personal",
			Service:  &ConnectionService{Id: google.Id, PolicyVersion: 7},
			Issuer:   &ConnectionIssuer{Iss: google.Issuer.Url, Endpoints: googleEndpoints},
			Account:  &ConnectionAccount{Name: "person@example.com"},
			Subject:  "109876543210987654321",
			Features: []*ConnectionFeature{{Name: "calendar", On: true}},
			Scopes:   googleScopes,
			ApiHosts: slices.Clone(google.ApiHosts.Hosts),
			Tokens: []*ConnectionTokenEntry{
				{
					Platform: DeviceSealPlatformDesktop, ClientId: googleDesktop,
					RefreshToken: testConnectionGoldenSecret(ConnectionRefreshTokenPurpose(googleDesktop), DeviceSealPlatformDesktop, 103, "desktop", "laptop"),
					IssuedMs:     1_780_000_000_000, Generation: 2, Scopes: googleScopes,
				},
				{
					Platform: DeviceSealPlatformIos, ClientId: googleIos,
					RefreshToken: testConnectionGoldenSecret(ConnectionRefreshTokenPurpose(googleIos), DeviceSealPlatformIos, 103, "phone"),
					IssuedMs:     1_785_000_000_000, Generation: 1, Scopes: slices.Clone(google.Identity.Scopes),
				},
			},
			Egress:  AclComputeEgressAuto,
			Exit:    exit,
			Generic: true,
			State:   ConnectionStateActive,
			Saved:   saved,
		},
		"microsoft.json": {
			Format:   connectionFormat,
			Label:    "work",
			Service:  &ConnectionService{Id: microsoft.Id, PolicyVersion: 7},
			Issuer:   &ConnectionIssuer{Iss: strings.ReplaceAll(microsoft.Issuer.IssTemplate, serviceTenantPlaceholder, microsoftTenant)},
			Account:  &ConnectionAccount{Name: "person@work.example", Tenant: microsoftTenant},
			Subject:  "AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ",
			Features: []*ConnectionFeature{{Name: "calendar", On: true}},
			Scopes:   microsoftScopes,
			ApiHosts: slices.Clone(microsoft.ApiHosts.Hosts),
			Tokens: []*ConnectionTokenEntry{{
				Platform: DeviceSealPlatformAny, ClientId: microsoftClient,
				RefreshToken: testConnectionGoldenSecret(ConnectionRefreshTokenPurpose(microsoftClient), DeviceSealPlatformAny, 1500, "desktop", "laptop", "phone"),
				IssuedMs:     1_790_000_000_000, Generation: 3, Scopes: microsoftScopes,
			}},
			Egress:  AclComputeEgressDirect,
			Generic: false,
			State:   ConnectionStateRejected,
			Reason:  ConnectionReasonInvalidGrant,
			Saved:   saved,
		},
		"android-google.json": {
			Format:   connectionFormat,
			Label:    "phone",
			Service:  &ConnectionService{Id: google.Id, PolicyVersion: 8},
			Issuer:   &ConnectionIssuer{Iss: google.Issuer.Url, Endpoints: &ServiceEndpoints{Userinfo: googleEndpoints.Userinfo}},
			Account:  &ConnectionAccount{Name: "person@example.com"},
			Subject:  "109876543210987654321",
			Features: []*ConnectionFeature{{Name: "calendar", On: true}},
			Scopes:   googleScopes,
			ApiHosts: slices.Clone(google.ApiHosts.Hosts),
			Tokens:   []*ConnectionTokenEntry{},
			Egress:   AclComputeEgressAuto,
			Generic:  true,
			State:    ConnectionStateActive,
			Saved: &ConnectionSaved{
				ConnectedBy: testConnectionGoldenId("android"), ConnectedAtMs: 1_780_000_000_000,
				WrittenBy: testConnectionGoldenId("android"), WrittenAtMs: 1_780_000_000_000,
			},
		},
		"own.json": {
			Format:   connectionFormat,
			Label:    "notes",
			Service:  &ConnectionService{Id: ServiceCustomId, Definition: ownJson},
			Issuer:   &ConnectionIssuer{Iss: own.Issuer.Url, Endpoints: own.Issuer.Endpoints},
			Account:  &ConnectionAccount{Name: "person"},
			Subject:  "f1e2d3c4-b5a6-4978-8a6b-5c4d3e2f1a0b",
			Features: []*ConnectionFeature{{Name: own.Features[0].Name, On: true}},
			Scopes:   slices.Clone(own.Features[0].Scopes),
			ApiHosts: slices.Clone(own.ApiHosts.Hosts),
			Tokens: []*ConnectionTokenEntry{{
				Platform: DeviceSealPlatformAny, ClientId: "own-client",
				RefreshToken: testConnectionGoldenSecret(ConnectionRefreshTokenPurpose("own-client"), DeviceSealPlatformAny, 64, "desktop"),
				IssuedMs:     1_790_000_000_000, Generation: 12, Scopes: slices.Clone(own.Features[0].Scopes),
			}},
			ClientSecret: testConnectionGoldenSecret(ConnectionClientSecretPurpose("own-client"), DeviceSealPlatformAny, 40, "desktop"),
			Egress:       AclComputeEgressAuto,
			Exit:         exit,
			Generic:      true,
			State:        ConnectionStateActive,
			Refresh: &ConnectionRefresh{
				AttemptId: testConnectionGoldenBytes("attempt", 16), SidecarId: testConnectionGoldenId("desktop"),
				ClientId: "own-client", Generation: 12, AtMs: 1_790_000_100_000,
			},
			Saved: saved,
		},
	}
}

// Each golden reads back to its bytes, holds to the format and the default settings, is what this build writes, and
// the keeper's kind parses it and writes it back whole.
func TestConnectionGolden(t *testing.T) {
	goldens := testConnectionGoldens(t)
	if *updateConnectionGoldens {
		for name, connection := range goldens {
			content, err := json.MarshalIndent(connection, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(testConnectionGoldenDirectory, name), append(content, '\n'), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	names, err := filepath.Glob(filepath.Join(testConnectionGoldenDirectory, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != len(goldens) {
		t.Errorf("%d goldens on disk, %d built", len(names), len(goldens))
	}
	settings := DefaultOauthSettings()
	var kind *DeviceSealRecordKind
	for _, registered := range deviceSealRecordKinds {
		if registered.FileName == connectionFileName {
			kind = registered
		}
	}
	if kind == nil {
		t.Fatal("connection.json is no registered sealed record kind")
	}
	for name, built := range goldens {
		content, err := os.ReadFile(filepath.Join(testConnectionGoldenDirectory, name))
		if err != nil {
			t.Fatal(err)
		}
		compact := &bytes.Buffer{}
		if err := json.Compact(compact, content); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		connection, err := parseConnectionRecord(content)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := connection.check(settings); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		written, err := connection.Marshal()
		if err != nil || !bytes.Equal(written, compact.Bytes()) {
			t.Errorf("%s does not read back to its bytes: %v", name, err)
		}
		builtBytes, err := built.Marshal()
		if err != nil || !bytes.Equal(builtBytes, compact.Bytes()) {
			t.Errorf("%s is not what this build writes; rerun with -update-connection-goldens if the format moved: %v", name, err)
		}
		record, err := kind.Parse(content)
		if err != nil {
			t.Fatalf("%s through the keeper's kind: %v", name, err)
		}
		kept, err := record.Marshal()
		if err != nil || !bytes.Equal(kept, compact.Bytes()) {
			t.Errorf("%s as the keeper writes it back: %v", name, err)
		}
		if got, want := len(record.SealedSecrets()), len(connection.Tokens); connection.ClientSecret == nil && got != want {
			t.Errorf("%s: the keeper keeps %d sealed values, want %d", name, got, want)
		}
		if cloned, err := connection.Clone().Marshal(); err != nil || !bytes.Equal(cloned, compact.Bytes()) {
			t.Errorf("%s: a clone differs: %v", name, err)
		}
	}
	own := goldens["own.json"]
	if secrets := own.SealedSecrets(); len(secrets) != 2 || secrets[1] != own.ClientSecret {
		t.Error("the keeper does not keep a person's own client's secret")
	}
}

// A record that does not hold to Connection v1 is refused, naming the field, never a value: a member it does not
// know, another format, two values, a token sealed under another client's purpose or platform, a client secret on a
// policy's service, a refresh attempt naming no entry or of the wrong size, a reason its state does not keep, two
// entries for one platform, a label outside its grammar, and a person's own service without its definition.
func TestConnectionFormatRefused(t *testing.T) {
	settings := DefaultOauthSettings()
	goldens := testConnectionGoldens(t)
	content, err := goldens["google.json"].Marshal()
	if err != nil {
		t.Fatal(err)
	}
	members := map[string]any{}
	if err := json.Unmarshal(content, &members); err != nil {
		t.Fatal(err)
	}
	members["access_token"] = "an access token, which the record never names"
	unknown, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseConnectionRecord(unknown); !errors.Is(err, ErrConnectionInvalid) || strings.Contains(err.Error(), "access token, which") {
		t.Errorf("a member the format does not know: %v", err)
	}
	if _, err := parseConnectionRecord(append(slices.Clone(content), content...)); !errors.Is(err, ErrConnectionInvalid) {
		t.Errorf("two values: %v", err)
	}
	cases := map[string]func(connection *Connection){
		"another format": func(connection *Connection) { connection.Format = 2 },
		"a token under another client's purpose": func(connection *Connection) {
			connection.Tokens[0].RefreshToken.Purpose = ConnectionRefreshTokenPurpose(connection.Tokens[1].ClientId)
		},
		"a token sealed for another platform": func(connection *Connection) {
			connection.Tokens[0].RefreshToken.Platform = DeviceSealPlatformIos
		},
		"a token entry for android": func(connection *Connection) {
			connection.Tokens[1].Platform, connection.Tokens[1].RefreshToken.Platform = DeviceSealPlatformAndroid, DeviceSealPlatformAndroid
		},
		"two entries for one platform": func(connection *Connection) {
			connection.Tokens[1].Platform, connection.Tokens[1].RefreshToken.Platform = DeviceSealPlatformDesktop, DeviceSealPlatformDesktop
		},
		"a client secret on a policy's service": func(connection *Connection) {
			connection.ClientSecret = testConnectionGoldenSecret(ConnectionClientSecretPurpose(connection.Tokens[0].ClientId), DeviceSealPlatformAny, 32, "desktop")
		},
		"a refresh naming no entry": func(connection *Connection) {
			connection.Refresh = &ConnectionRefresh{AttemptId: make([]byte, 16), SidecarId: NewId(), ClientId: "no-such-client", Generation: 1, AtMs: 1}
		},
		"a refresh attempt of 8 bytes": func(connection *Connection) {
			connection.Refresh = &ConnectionRefresh{AttemptId: make([]byte, 8), SidecarId: NewId(), ClientId: connection.Tokens[0].ClientId, Generation: 2, AtMs: 1}
		},
		"a reason an active state keeps none of": func(connection *Connection) { connection.Reason = ConnectionReasonInvalidGrant },
		"a suspended state rejected's reason": func(connection *Connection) {
			connection.State, connection.Reason = ConnectionStateSuspended, ConnectionReasonRefreshLost
		},
		"a label outside its grammar":        func(connection *Connection) { connection.Label = "-personal" },
		"an egress only policy sets":         func(connection *Connection) { connection.Egress = AclComputeEgressExits },
		"a policy's service with no version": func(connection *Connection) { connection.Service.PolicyVersion = 0 },
		"a person's own service without its definition": func(connection *Connection) {
			connection.Service = &ConnectionService{Id: ServiceCustomId}
		},
		"a scope twice": func(connection *Connection) { connection.Scopes = append(connection.Scopes, connection.Scopes[0]) },
		"no subject":    func(connection *Connection) { connection.Subject = "" },
		"an issuer that is no URL or host": func(connection *Connection) {
			connection.Issuer.Iss = "http://issuer.example"
		},
	}
	for name, edit := range cases {
		connection := goldens["google.json"].Clone()
		edit(connection)
		err := connection.check(settings)
		if err == nil {
			t.Errorf("%s passed", name)
			continue
		}
		if !errors.Is(err, ErrConnectionInvalid) && !errors.Is(err, errConnectionFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !ConnectionLabelValid("work-2", settings) || ConnectionLabelValid(strings.Repeat("a", 33), settings) || ConnectionLabelValid("Work", settings) {
		t.Error("the label's grammar")
	}
}

// Nothing in Connection v1 but a plan's own members can hold an access token, and nothing at all a code or a verifier:
// no other member is named for one (Q-CONN-4). A plan's login names its shared access token, its generation and its
// expiry under plan alone (§30.6), and Connection.checkSealed refuses a plan member on a service's record.
func TestConnectionNamesNoAccessToken(t *testing.T) {
	connection := reflect.TypeFor[Connection]()
	for i := 0; i < connection.NumField(); i += 1 {
		field := connection.Field(i)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		names := serviceJsonMemberNames(field.Type)
		names[name] = true
		for name := range names {
			for _, word := range []string{"access", "code", "verifier", "id_token", "password"} {
				if !strings.Contains(name, word) {
					continue
				}
				if field.Name == "Plan" && word == "access" &&
					slices.Contains([]string{"access_token", "access_generation", "access_expires_ms"}, name) {
					continue
				}
				t.Errorf("connection.json names %q", name)
			}
		}
	}
}
