//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// api's answers to a log's move, one after the other, and the bodies it was sent.
type testConfigLogMoveServer struct {
	t       *testing.T
	answers []string
	sent    []map[string]any
	// refuses before any answer, as no connection does
	err error
}

func (self *testConfigLogMoveServer) RoundTrip(request *http.Request) (*http.Response, error) {
	if self.err != nil {
		return nil, self.err
	}
	if request.Method != "POST" || request.URL.Path != "/network/config/adopt" || len(self.answers) == 0 {
		self.t.Errorf("%s %s with %d answers left", request.Method, request.URL.Path, len(self.answers))
		return nil, errors.New("no answer")
	}
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	sent := map[string]any{}
	if err := json.Unmarshal(body, &sent); err != nil {
		self.t.Error(err)
	}
	self.sent = append(self.sent, sent)
	statusStr, answer, _ := strings.Cut(self.answers[0], " ")
	self.answers = self.answers[1:]
	status := 0
	fmt.Sscan(statusStr, &status)
	return &http.Response{
		StatusCode: status, Request: request, Body: io.NopCloser(strings.NewReader(answer)),
		Header: http.Header{"Content-Type": {"application/json"}, "Date": {testApiClock().UTC().Format(http.TimeFormat)}},
	}, nil
}

func newTestConfigLogMoveServer(t *testing.T, answers ...string) (*testConfigLogMoveServer, *SidecarApi) {
	t.Helper()
	server := &testConfigLogMoveServer{t: t, answers: answers}
	api, err := newSidecarApi(validSidecarSettings(), server, testApiClock)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("jwt")
	return server, api
}

// The person's page learns the price and the devices without a byte of the log. The log goes out with the calls that
// need it, whole, and a refusal keeps the devices and the tip it names.
func TestStorageUpgradeSendsTheLogOnlyWhereItIsAskedFor(t *testing.T) {
	genesisSha256, chain, digest := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	encoded := func(body []byte) string {
		text, _ := json.Marshal(body)
		return string(text)
	}
	deviceId, clientId, moveId := NewId(), NewId(), NewId()
	server, api := newTestConfigLogMoveServer(t,
		fmt.Sprintf(`200 {"devices":[{"client_id":%q,"sidecar_id":%q,"identity_key_sha256":%s}],"included_byte_count":-1,"month_nano_usd_per_gb":20000000}`, clientId, deviceId, encoded(digest)),
		fmt.Sprintf(`409 {"error":"The tip moved.","code":"move_devices","missing":[%q]}`, clientId),
		fmt.Sprintf(`200 {"n":7,"chain":%s}`, encoded(chain)),
		fmt.Sprintf(`409 {"error":"The tip moved.","code":"config_tip_moved","tip":{"n":7,"chain":%s}}`, encoded(chain)),
		fmt.Sprintf(`200 {"state":"adopted","move_id":%q,"tip":{"n":9,"chain":%s},"genesis_sha256":%s}`, moveId, encoded(chain), encoded(genesisSha256)),
		`200 {"state":"gone"}`,
		`200 {"n":7,"chain":"AAAA"}`,
	)
	upload := &ConfigReseedUpload{SignedGenesis: []byte("genesis"), Entries: [][]byte{[]byte("one")}, Rows: [][]byte{[]byte("rows")}, ConfigPushes: [][]byte{[]byte("push")}}

	check, err := api.CheckConfigLogMove(t.Context(), nil, 12, 3)
	if err != nil || check.Tip != nil || check.IncludedByteCount != -1 || check.MonthNanoUsdPerGb != 20000000 ||
		len(check.Devices) != 1 || check.Devices[0].SidecarId != deviceId || !bytes.Equal(check.Devices[0].IdentityKeySha256, digest) {
		t.Fatalf("%+v %v", check, err)
	}
	if sent := server.sent[0]; sent["step"] != "check" || sent["byte_count"] != 12.0 || sent["seat_count"] != 3.0 ||
		sent["genesis"] != nil || sent["entries"] != nil || sent["rows"] != nil || sent["config_pushes"] != nil {
		t.Fatalf("the question before the person agreed carried %v", sent)
	}

	_, err = api.ReserveConfigLogMove(t.Context(), moveId, upload)
	var refusal *ConfigLogMoveError
	if !errors.As(err, &refusal) || !isConfigLogMoveCode(err, configLogMoveDevicesCode) || len(refusal.Missing) != 1 || refusal.Missing[0] != clientId {
		t.Fatalf("a refused reservation: %+v", err)
	}
	if sent := server.sent[1]; sent["step"] != "reserve" || sent["move_id"] != moveId.String() || sent["genesis"] == nil ||
		len(sent["entries"].([]any)) != 1 || len(sent["rows"].([]any)) != 1 || len(sent["config_pushes"].([]any)) != 1 {
		t.Fatalf("a reservation carried %v", sent)
	}

	tip := &bridge.AuthPin{Version: 7, Chain: chain}
	if pin, err := api.AdoptConfigLog(t.Context(), moveId, upload); err != nil || !equalConfigAdoptionPin(pin, tip) {
		t.Fatalf("%v %v", pin, err)
	}
	if sent := server.sent[2]; sent["step"] != nil || sent["move_id"] != moveId.String() || sent["genesis"] == nil {
		t.Fatalf("an adoption carried %v", sent)
	}
	if _, err := api.AdoptConfigLog(t.Context(), moveId, upload); !errors.As(err, &refusal) || !equalConfigAdoptionPin(refusal.Tip, tip) {
		t.Fatalf("an adoption at another tip: %v", err)
	}
	if move, err := api.ConfigLogMove(t.Context(), nil); err != nil || move.State != ConfigLogMoveAdopted || move.MoveId != moveId ||
		move.Tip.GetVersion() != 9 || !bytes.Equal(move.GenesisSha256, genesisSha256) {
		t.Fatalf("%+v %v", move, err)
	}
	if _, err := api.ConfigLogMove(t.Context(), &moveId); !errors.Is(err, ErrSidecarApiReply) {
		t.Fatalf("a state this build doesn't know: %v", err)
	}
	if _, err := api.AdoptConfigLog(t.Context(), moveId, upload); !errors.Is(err, ErrSidecarApiReply) {
		t.Fatalf("a tip that is none: %v", err)
	}
}

// What a store that knows of no stop hears of its log: a reservation is given up before the store may append, and only
// api's own word counts.
func TestStorageUpgradeAsksWhereItsLogIs(t *testing.T) {
	genesisSha256 := bytes.Repeat([]byte{1}, 32)
	moveId := NewId()
	state := func(word string, digest []byte) string {
		text, _ := json.Marshal(digest)
		return fmt.Sprintf(`200 {"state":%q,"move_id":%q,"genesis_sha256":%s}`, word, moveId, text)
	}
	held := ConfigHostedLog{State: ConfigHostedLogHeld, MigrationId: moveId}
	arriving := ConfigHostedLog{State: ConfigHostedLogArriving, MigrationId: moveId}
	for _, test := range []struct {
		name    string
		answers []string
		want    ConfigHostedLog
		refused bool
	}{
		{name: "no move", answers: []string{`200 {}`}},
		{name: "given up", answers: []string{state("ended", nil)}},
		{name: "servers that know no moves", answers: []string{`409 {"code":"local_store"}`}},
		{name: "there", answers: []string{state("adopted", genesisSha256)}, want: held},
		{name: "another store's log", answers: []string{state("adopted", bytes.Repeat([]byte{9}, 32))}},
		{name: "being written", answers: []string{state("writing", genesisSha256)}, want: arriving},
		{name: "reserved, given up", answers: []string{state("reserved", genesisSha256), `200 {}`}},
		{name: "reserved, written meanwhile", answers: []string{state("reserved", genesisSha256), `409 {"code":"move_writing"}`}, want: arriving},
		{name: "reserved, taken meanwhile", answers: []string{state("reserved", genesisSha256), `409 {"code":"config_adopted"}`}, want: arriving},
		{name: "reserved, not given up", answers: []string{state("reserved", genesisSha256), `403 {"code":"config_unadmitted"}`}, refused: true},
		{name: "no answer", answers: []string{`503 {"code":"unavailable"}`}, refused: true},
	} {
		server, api := newTestConfigLogMoveServer(t, test.answers...)
		got, err := api.HostedConfigLog(t.Context(), genesisSha256)
		if (err != nil) != test.refused || got != test.want || len(server.answers) != 0 || errors.Is(err, ErrConfigHostedNotConnected) {
			t.Errorf("%s: %+v %v, %d answers unread", test.name, got, err, len(server.answers))
		}
		if len(server.sent) == 2 && (server.sent[1]["step"] != "cancel" || server.sent[1]["move_id"] != moveId.String()) {
			t.Errorf("%s: gave up %v", test.name, server.sent[1])
		}
	}

	// it went home from there: whose store writes on is for the tip to say, and an answer without one is none
	chain, _ := json.Marshal(bytes.Repeat([]byte{7}, 32))
	digest, _ := json.Marshal(genesisSha256)
	_, home := newTestConfigLogMoveServer(t, fmt.Sprintf(`200 {"state":"released","tip":{"n":4,"chain":%s},"genesis_sha256":%s}`, chain, digest),
		fmt.Sprintf(`200 {"state":"released","genesis_sha256":%s}`, digest))
	if got, err := home.HostedConfigLog(t.Context(), genesisSha256); err != nil || got.State != ConfigHostedLogReleased ||
		got.Tip.GetVersion() != 4 || !bytes.Equal(got.Tip.GetChain(), bytes.Repeat([]byte{7}, 32)) {
		t.Fatalf("a log that went home: %+v %v", got, err)
	}
	if _, err := home.HostedConfigLog(t.Context(), genesisSha256); !errors.Is(err, ErrSidecarApiReply) {
		t.Fatalf("one that names no tip: %v", err)
	}

	server, api := newTestConfigLogMoveServer(t, `200 {}`)
	server.err = errors.New("no route")
	if _, err := api.HostedConfigLog(t.Context(), genesisSha256); !errors.Is(err, ErrConfigHostedNotConnected) {
		t.Fatalf("before the first answer: %v", err)
	}
	server.err = nil
	if _, err := api.HostedConfigLog(t.Context(), genesisSha256); err != nil {
		t.Fatal(err)
	}
	server.err = errors.New("no route")
	if _, err := api.HostedConfigLog(t.Context(), genesisSha256); err == nil || errors.Is(err, ErrConfigHostedNotConnected) {
		t.Fatalf("a lost connection later: %v", err)
	}
}
