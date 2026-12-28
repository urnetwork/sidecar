//go:build !sidecar_http

// §9's route bodies as they cross the wire: every field survives JSON under its design name, a ticket and
// a claim pass through untouched, and what §2.8 does not list stays off the wire (I-18).

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/connect"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	testSocketApiId      = connect.Id{1: 1, 15: 1}
	testSocketApiOtherId = connect.Id{1: 2, 15: 2}
)

// A registration with every field set.
func testSocketApiRegistration() *SocketRegistration {
	return &SocketRegistration{
		Name:       "tls/443/blog",
		NameToken:  bytes.Repeat([]byte{0x01}, socketTokenByteCount),
		SealedName: bytes.Repeat([]byte{0x02}, socketSealByteCount),
		ListenId:   &testSocketApiId,
		Protocol:   "tls",
		Version:    2,
		Alpn:       []string{"h2", "http/1.1"},
		AppMode:    "raw",
		Weight:     100,
		MaxStreams: 256,
		Exclusive:  true,
		Affinity:   true,
		Serving:    true,
		Draining:   true,
		Inflight:   3,
		Claim:      []byte{0x03},
		// 17.2.10's two lists
		CertifiedNames: []string{"app.customer.example"},
		AcmeNames:      []*SocketAcmeName{{Name: "app.customer.example", ClaimSeq: 4}},
		// an evs/store registration's (owner decision 816)
		StoreGenesis: bytes.Repeat([]byte{0x06}, 32),
		// a tls/ registration's stated expiry (D-TLS-16; QD-1576)
		GrantExpireMillis: 1_800_000_000_000,
	}
}

// A listeners list's entry with every field set.
func testSocketApiListenersEntry() *SocketListenersEntry {
	return &SocketListenersEntry{
		ListenerClientId: &testSocketApiId,
		SidecarId:        &testSocketApiOtherId,
		ListenId:         &testSocketApiId,
		Protocol:         SocketStoreProtocol,
		Version:          SocketStoreProtocolVersion,
		Alpn:             []string{"h2"},
		AppMode:          SocketStoreAppModeNetwork,
		StoreGenesis:     bytes.Repeat([]byte{0x07}, 32),
		Serving:          true,
		Draining:         true,
		Claim:            []byte{0x08},
	}
}

// One value of every route body, with every field set but those the wire must not carry.
func testSocketApiBodies() []any {
	key := &SocketTicketKey{KeyId: "synthetic-key", PublicKey: []byte{0x01}, ExpireTimeMillis: 2}
	failure := &SocketError{Code: SocketErrorCodeUnavailable, RetryAfterMs: 100}
	findTicket := &SocketFindTicket{Ticket: []byte{0x04}, Claim: []byte{0x05}}
	return []any{
		&SocketRegistrationsArgs{
			SetVersion:    7,
			KeyStart:      []byte{0x01},
			KeyEnd:        []byte{0x02},
			Registrations: []*SocketRegistration{testSocketApiRegistration()},
		},
		&SocketRegistrationsResult{
			Statuses:         []SocketRegistrationStatus{SocketRegistrationStatusOk, SocketRegistrationStatusRevoked},
			SetVersion:       7,
			ServerTimeMillis: 1,
			TicketKeys:       []*SocketTicketKey{key},
			LeaseTicketKeys:  [][]byte{bytes.Repeat([]byte{0x06}, SocketTicketKeyByteCount), {}},
			QuotaRefusals: []*QuotaRefusal{{
				LimitKey: "tls_endpoints", Limit: 5, Used: 5, RetryAfterMs: 1000, Upgrade: true,
				CaseId: "00000000-0000-4000-8000-000000000001", UntilMs: 1_800_000_000_000,
			}, nil},
			UrnetworkEdge:  &testSocketApiOtherId,
			StreamsStopped: true,
			Error:          failure,
		},
		&SocketFindArgs{
			Name:          "tls/443/blog",
			NameToken:     []byte{0x01},
			NetworkId:     &testSocketApiId,
			Protocol:      "tls",
			MinVersion:    1,
			Alpn:          []string{"h2"},
			ServerName:    "app.customer.example",
			AffinityKey:   []byte{0x02},
			FailedTickets: []*SocketFailedTicket{{Ticket: []byte{0x03}, Reason: SocketFailedReasonTimeout}},
			ClientIds:     []*connect.Id{&testSocketApiId, &testSocketApiOtherId},
			Holder:        &testSocketApiOtherId,
		},
		&SocketFindResult{Primary: findTicket, Backup: findTicket, Error: failure},
		&SocketListResult{
			Names:      []*SocketListName{{Name: "tls/443/blog", NameToken: []byte{0x01}, SealedName: []byte{0x02}}},
			NextCursor: "cursor",
			Error:      failure,
		},
		&SocketKeysResult{Keys: []*SocketTicketKey{key}},
		&SocketListenersArgs{Name: SocketStoreName, NameToken: []byte{0x01}, Cursor: "cursor"},
		&SocketListenersResult{
			Listeners: []*SocketListenersEntry{testSocketApiListenersEntry()},
			Cursor:    "cursor",
			Error:     failure,
		},
	}
}

// Whether every field of value that the wire carries is set, however deep, so a body above that left one
// out proves nothing about it.
func testSocketApiUnsetFields(value reflect.Value, path string) []string {
	unset := []string{}
	switch value.Kind() {
	case reflect.Pointer:
		if value.IsNil() {
			return []string{path}
		}
		if value.Type().Elem().Kind() == reflect.Struct && value.Type() != reflect.TypeFor[*connect.Id]() {
			return testSocketApiUnsetFields(value.Elem(), path)
		}
	case reflect.Slice:
		if value.Len() == 0 {
			return []string{path}
		}
		if value.Type().Elem().Kind() == reflect.Pointer {
			return testSocketApiUnsetFields(value.Index(0), path)
		}
	case reflect.Struct:
		for index := range value.NumField() {
			field := value.Type().Field(index)
			if field.Tag.Get("json") != "-" {
				unset = append(unset, testSocketApiUnsetFields(value.Field(index), path+"."+field.Name)...)
			}
		}
	default:
		if value.IsZero() {
			return []string{path}
		}
	}
	return unset
}

// Every field of every body comes back as it went, and none was left unset to pass.
func TestSocketRouteBodiesRoundTrip(t *testing.T) {
	for _, body := range testSocketApiBodies() {
		bodyType := reflect.TypeOf(body).Elem()
		if unset := testSocketApiUnsetFields(reflect.ValueOf(body), bodyType.Name()); len(unset) != 0 {
			t.Errorf("unset, so unproved: %v", unset)
		}
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		decoded := reflect.New(bodyType).Interface()
		if err := json.Unmarshal(encoded, decoded); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(decoded, body) {
			t.Errorf("%s: %s came back as %+v", bodyType.Name(), encoded, decoded)
		}
	}
}

// The keys a body shows, sorted.
func testSocketApiKeys(t *testing.T, body any) []string {
	t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	keyValues := map[string]json.RawMessage{}
	if err := json.Unmarshal(encoded, &keyValues); err != nil {
		t.Fatal(err)
	}
	return slices.Sorted(maps.Keys(keyValues))
}

// Wire names are §9.5's and §9.15's as written, and this is where a rename would show.
func TestSocketRouteBodyNames(t *testing.T) {
	cases := []struct {
		body any
		keys []string
	}{
		{
			body: testSocketApiRegistration(),
			keys: []string{
				"acme_names", "affinity", "alpn", "app_mode", "certified_names", "claim", "draining", "exclusive",
				"grant_expire_millis", "inflight", "listen_id", "max_streams", "name", "name_token", "protocol",
				"sealed_name", "serving", "store_genesis", "version", "weight",
			},
		},
		// a registration with neither of 17.2.10's lists, of no evs/store name and stating no expiry shows none of them
		{
			body: func() *SocketRegistration {
				registration := testSocketApiRegistration()
				registration.CertifiedNames = nil
				registration.AcmeNames = nil
				registration.StoreGenesis = nil
				registration.GrantExpireMillis = 0
				return registration
			}(),
			keys: []string{
				"affinity", "alpn", "app_mode", "claim", "draining", "exclusive", "inflight", "listen_id", "max_streams",
				"name", "name_token", "protocol", "sealed_name", "serving", "version", "weight",
			},
		},
		{body: &SocketAcmeName{}, keys: []string{"claim_seq", "name"}},
		{body: &SocketRegistrationsArgs{}, keys: []string{"key_end", "key_start", "registrations", "set_version"}},
		{
			body: &SocketRegistrationsResult{Error: &SocketError{}},
			keys: []string{
				"error", "lease_ticket_keys", "server_time", "set_version", "statuses", "streams_stopped", "ticket_keys",
				"urnetwork_edge",
			},
		},
		{body: &SocketTicketKey{}, keys: []string{"expire_time_millis", "key_id", "public_key"}},
		{body: &SocketError{Code: SocketErrorCodeBusy, RetryAfterMs: 1}, keys: []string{"code", "retry_after_ms"}},
		{body: &SocketFindTicket{}, keys: []string{"claim", "ticket"}},
		{body: &SocketFailedTicket{}, keys: []string{"reason", "ticket"}},
		{body: &SocketKeysResult{}, keys: []string{"keys"}},
		{body: &SocketListResult{}, keys: []string{"names", "next_cursor"}},
		// a Find shows only what the call holds, so a refusal holds no ticket
		{body: &SocketFindResult{Error: &SocketError{}}, keys: []string{"error"}},
		{body: &SocketFindArgs{}, keys: []string{"network_id"}},
		// the listeners list (§9.6): a call names one name, and an answer shows its page and cursor
		{body: &SocketListenersArgs{Name: SocketStoreName}, keys: []string{"name"}},
		{body: &SocketListenersArgs{NameToken: []byte{0x01}, Cursor: "c"}, keys: []string{"cursor", "name_token"}},
		{body: &SocketListenersResult{}, keys: []string{"cursor", "listeners"}},
		{
			body: testSocketApiListenersEntry(),
			keys: []string{
				"alpn", "app_mode", "claim", "draining", "listen_id", "listener_client_id", "protocol", "serving",
				"sidecar_id", "store_genesis", "version",
			},
		},
		// another name's entry shows no store_genesis
		{
			body: &SocketListenersEntry{},
			keys: []string{
				"alpn", "app_mode", "claim", "draining", "listen_id", "listener_client_id", "protocol", "serving",
				"sidecar_id", "version",
			},
		},
	}
	for _, c := range cases {
		if keys := testSocketApiKeys(t, c.body); !slices.Equal(keys, c.keys) {
			t.Errorf("%T shows %v, want %v", c.body, keys, c.keys)
		}
	}
}

// §9.9's codes, §9.5's statuses and the reasons are what a client and the metrics read.
func TestSocketRouteValues(t *testing.T) {
	cases := []struct {
		got  string
		want string
	}{
		{got: string(SocketRegistrationStatusOk), want: "ok"},
		{got: string(SocketRegistrationStatusRevoked), want: "revoked"},
		{got: string(SocketRegistrationStatusDenied), want: "denied"},
		{got: string(SocketRegistrationStatusTaken), want: "taken"},
		{got: string(SocketRegistrationStatusInvalid), want: "invalid"},
		{got: string(SocketErrorCodeNoListener), want: "no_listener"},
		{got: string(SocketErrorCodeBusy), want: "busy"},
		{got: string(SocketErrorCodeDenied), want: "denied"},
		{got: string(SocketErrorCodeQuota), want: "quota"},
		{got: string(SocketErrorCodeUnavailable), want: "unavailable"},
		{got: string(SocketErrorCodeStale), want: "stale"},
		{got: string(SocketErrorCodeInvalid), want: "invalid"},
		{got: string(SocketFailedReasonTimeout), want: "timeout"},
		{got: string(SocketFailedReasonRefused), want: "refused"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%q, want %q", c.got, c.want)
		}
	}
}

// Find's filter rides the wire under sock-2's names, and a custom host's server name with it (17.2.10): each field
// crosses JSON as it was set, and a Find that asks nothing carries none of them.
func TestSocketFindArgsCarriesItsFilterOnTheWire(t *testing.T) {
	args := &SocketFindArgs{
		NameToken:  []byte{0x01},
		NetworkId:  &testSocketApiId,
		Protocol:   "tls",
		MinVersion: 3,
		Alpn:       []string{"h2"},
		ServerName: "app.customer.example",
	}
	encoded, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	decoded := &SocketFindArgs{}
	if err := json.Unmarshal(encoded, decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Protocol != "tls" || decoded.MinVersion != 3 || len(decoded.Alpn) != 1 || decoded.Alpn[0] != "h2" ||
		decoded.ServerName != "app.customer.example" {
		t.Errorf("read from the wire: %+v", decoded)
	}
	plain, err := json.Marshal(&SocketFindArgs{NameToken: []byte{0x01}, NetworkId: &testSocketApiId})
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"protocol", "min_version", "alpn", "server_name"} {
		if strings.Contains(string(plain), text) {
			t.Errorf("%q in a Find that asks nothing: %s", text, plain)
		}
	}
}

// A ticket and its claim cross JSON as the bytes they arrived as: a Find's answer is what a dialer
// presents, and what the service takes back as a failed ticket, with no decoding between.
func TestSocketFindTicketCarriesTheBytesThatVerify(t *testing.T) {
	vectors := testReadSocketTicketVectors(t)
	keys := vectors.ticketKeys(t)
	for _, vector := range vectors.Tickets {
		received := testSocketHex(t, vector.Received)
		encoded, err := json.Marshal(&SocketFindResult{Primary: &SocketFindTicket{Ticket: received, Claim: []byte{0x01}}})
		if err != nil {
			t.Fatal(err)
		}
		result := &SocketFindResult{}
		if err := json.Unmarshal(encoded, result); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(result.Primary.Ticket, received) {
			t.Errorf("%s: the bytes changed", vector.Name)
		}
		if _, err := VerifySocketTicket(result.Primary.Ticket, keys, vectors.NowMillis); err != nil {
			t.Errorf("%s: %v", vector.Name, err)
		}
		stream := &protocol.StreamOpen{Ticket: result.Primary.Ticket}
		streamBytes, err := proto.Marshal(stream)
		if err != nil {
			t.Fatal(err)
		}
		opened := &protocol.StreamOpen{}
		if err := proto.Unmarshal(streamBytes, opened); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifySocketTicket(opened.GetTicket(), keys, vectors.NowMillis); err != nil {
			t.Errorf("%s through StreamOpen: %v", vector.Name, err)
		}
	}
}

// The store socket's fields (owner decision 816; §9.5, §9.6): an evs/store registration's store_genesis and a Find's
// holder cross JSON as they were set, and a registration or a Find of any other name carries neither key, so a name
// that is no store's shows the service nothing new.
func TestSocketApiStoreFieldsRideTheWire(t *testing.T) {
	genesis := bytes.Repeat([]byte{0x2a}, DefaultSocketFormatSettings().StoreGenesisByteCount)
	registration := &SocketRegistration{
		Name:         SocketStoreName,
		ListenId:     &testSocketApiId,
		Protocol:     SocketStoreProtocol,
		Version:      SocketStoreProtocolVersion,
		AppMode:      SocketStoreAppModeIsland,
		StoreGenesis: genesis,
	}
	find := &SocketFindArgs{Name: SocketStoreName, NetworkId: &testSocketApiId, Holder: &testSocketApiOtherId}
	for _, body := range []any{registration, find} {
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		decoded := reflect.New(reflect.TypeOf(body).Elem()).Interface()
		if err := json.Unmarshal(encoded, decoded); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(decoded, body) {
			t.Errorf("%T: %s came back as %+v", body, encoded, decoded)
		}
	}
	for _, body := range []any{
		&SocketRegistration{Name: "tls/443/blog", ListenId: &testSocketApiId, Protocol: "tls", AppMode: "http"},
		&SocketFindArgs{Name: "tls/443/blog", NetworkId: &testSocketApiId},
	} {
		for _, key := range testSocketApiKeys(t, body) {
			if key == "store_genesis" || key == "holder" {
				t.Errorf("%T of another name shows %q", body, key)
			}
		}
	}
}

// §9.9's store socket's identifiers and sizes: the two marks fit what a registration's app_mode holds, its
// store_genesis is a SHA-256, and its protocol is evs-store version 1.
func TestSocketApiStoreIdentifiers(t *testing.T) {
	format := DefaultSocketFormatSettings()
	for _, mark := range []string{SocketStoreAppModeNetwork, SocketStoreAppModeIsland} {
		if format.AppModeMaxByteCount < len(mark) {
			t.Errorf("the mark %q is past app_mode's %d bytes", mark, format.AppModeMaxByteCount)
		}
	}
	if SocketStoreAppModeNetwork != "network" || SocketStoreAppModeIsland != "island" {
		t.Error("the marks are not §9.5's words")
	}
	if format.StoreGenesisByteCount != sha256.Size {
		t.Errorf("store_genesis is %d bytes", format.StoreGenesisByteCount)
	}
	if SocketStoreProtocol != "evs-store" || SocketStoreProtocolVersion != 1 || len(SocketStoreProtocol) > format.ProtocolMaxByteCount {
		t.Errorf("the protocol is %q version %d", SocketStoreProtocol, SocketStoreProtocolVersion)
	}
	if _, namespace, err := ParseSocketName(SocketStoreName); err != nil || namespace != SocketNamespaceStore {
		t.Errorf("%q reads as %d: %v", SocketStoreName, namespace, err)
	}
}

// A listeners list's entry carries its claim as the bytes the listener filed, the ones a caller verifies against the
// listener's binding before acting on the entry (§9.6), and its page's cursor as the service gave it.
func TestSocketApiListenersAnswerCarriesTheClaimAsFiled(t *testing.T) {
	claim := []byte{0x0a, 0x10, 0x00, 0xff, 0x7f}
	result := &SocketListenersResult{
		Listeners: []*SocketListenersEntry{{ListenerClientId: &testSocketApiId, SidecarId: &testSocketApiOtherId, Claim: claim}},
		Cursor:    "opaque/cursor:1",
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	decoded := &SocketListenersResult{}
	if err := json.Unmarshal(encoded, decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Listeners) != 1 || !bytes.Equal(decoded.Listeners[0].Claim, claim) || decoded.Cursor != result.Cursor {
		t.Errorf("read back as %+v", decoded)
	}
	if *decoded.Listeners[0].SidecarId != testSocketApiOtherId || *decoded.Listeners[0].ListenerClientId != testSocketApiId {
		t.Errorf("ids read back as %v %v", decoded.Listeners[0].SidecarId, decoded.Listeners[0].ListenerClientId)
	}
}
