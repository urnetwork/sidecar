//go:build sidecar_check

// X9's planted violations, one per clause of x9_test.go. The fixture's connect is a git checkout whose
// main is the clean tree (fixture_test.go), so a plant written to its working tree is HEAD against main,
// as a connect track's change is against connect's main. Protos build with the real protoc.

package check

import (
	"slices"
	"strings"
	"testing"
)

// The rules' reports, captured.
func x9Reports(repository *repository) *[]string {
	reports := []string{}
	repository.report = func(format string, arguments ...any) {
		reports = append(reports, findingf(format, arguments...))
	}
	return &reports
}

// A test file in the fixture's connect declaring each named test.
func plantConnectTests(fixture *fixture, file string, names ...string) {
	source := strings.Builder{}
	source.WriteString("package connect\n\nimport \"testing\"\n")
	for _, name := range names {
		source.WriteString("\nfunc " + name + "(t *testing.T) {}\n")
	}
	fixture.writeSibling("connect/"+file, source.String())
}

func TestX9FailsOnAnExportedReservedRegistration(t *testing.T) {
	fixture := newFixture(t)
	fixture.writeSibling("connect/subprotocol.go", "package connect\n\nfunc RegisterReservedSubprotocol(id uint16) {}\n")
	wantFindings(t, fixture.open().x9ShapeFindings(t), "C1: connect exports RegisterReservedSubprotocol")
}

func TestX9FailsOnAFilterOption(t *testing.T) {
	fixture := newFixture(t)
	fixture.writeSibling("connect/subprotocol.go", `package connect

type SubprotocolListenerOption struct{}

func WithSubprotocolControlSource() SubprotocolListenerOption {
	return SubprotocolListenerOption{}
}

func WithSubprotocolMaxByteCount(byteCount int) SubprotocolListenerOption {
	return SubprotocolListenerOption{}
}
`)
	wantFindings(t, fixture.open().x9ShapeFindings(t), "C2: connect's WithSubprotocolMaxByteCount makes a SubprotocolListenerOption")
}

// C4's own file passes; another js file over a browser WebSocket is a second carrier, and fails.
func TestX9FailsOnAJsCarrier(t *testing.T) {
	fixture := newFixture(t)
	fixture.writeSibling("connect/"+x9BrowserCarrierFile, "package connect\n\n// C4's browser WebSocket carrier.\nfunc NewBrowserWebSocketCarrier() {}\n")
	wantFindings(t, fixture.open().x9ShapeFindings(t))

	fixture.writeSibling("connect/transport_ws_js.go", "package connect\n\n// A browser WebSocket carrier.\nfunc dialBrowserSocket() {}\n")
	wantFindings(t, fixture.open().x9ShapeFindings(t), "C4: connect's transport_ws_js.go is a js carrier over a browser WebSocket beside C4's own")
}

// C4 lands at M13a (owner decision 794), past every gate merge-out passes, so no gate asks for it; once its marker is
// in connect, its default-off test is asked for at every gate.
func TestX9HoldsC4ToM13(t *testing.T) {
	row := x9RowById("C4")
	if row == nil || row.disposition != x9Lands || row.milestone != 13 || !strings.Contains(row.task, "HARN-M13-02") {
		t.Fatalf("C4's row is %+v, not HARN-M13-02's at M13", row)
	}
	fixture := newFixture(t)
	for _, finding := range fixture.open().x9ReadyForMainFindings(t, 10) {
		if strings.Contains(finding, "C4 is due") {
			t.Errorf("a gate at M10 asks for C4: %s", finding)
		}
	}
	fixture.writeSibling("connect/"+x9BrowserCarrierFile, "package connect\n\n// C4's browser WebSocket carrier.\nfunc NewBrowserWebSocketCarrier() {}\n")
	wantFindings(t, fixture.open().x9ReadyForMainFindings(t, 0), "C4's marker NewBrowserWebSocketCarrier is in connect, and its default-off test")

	plantConnectTests(fixture, "transport_carrier_ws_auth_test.go", "TestWebSocketCarrierIsOffByDefault")
	wantFindings(t, fixture.open().x9ReadyForMainFindings(t, 0))
}

func TestX9FailsOnATunForwarder(t *testing.T) {
	fixture := newFixture(t)
	fixture.writeSibling("connect/tun_forward.go", "package connect\n\nfunc NewTunForwarder() {}\n")
	wantFindings(t, fixture.open().x9ShapeFindings(t), "C6b: connect declares NewTunForwarder")
}

func TestX9FailsOnACallerLaneKey(t *testing.T) {
	fixture := newFixture(t)
	fixture.writeSibling("connect/transfer.go", "package connect\n\ntype TransferOptions struct {\n\tAck     bool\n\tLaneKey uint32\n}\n")
	wantFindings(t, fixture.open().x9ShapeFindings(t), "C7: TransferOptions.LaneKey is a caller lane key")
}

// URmessage's push value is on connect's main and is not X8's, so only a value main lacks fails.
func TestX9FailsOnAPushMessageType(t *testing.T) {
	fixture := newFixture(t)
	fixture.writeSibling("connect/protocol/frame.proto", "syntax = \"proto3\";\npackage bringyour;\n\nenum MessageType {\n    TransferPack = 0;\n    MessageServerPush = 1002;\n}\n")
	fixture.commitConnect("a MessageType with URmessage's push")
	wantFindings(t, fixture.open().x9ShapeFindings(t))

	fixture.writeSibling("connect/protocol/frame.proto", "syntax = \"proto3\";\npackage bringyour;\n\nenum MessageType {\n    TransferPack = 0;\n    MessageServerPush = 1002;\n    SidecarPush = 40;\n}\n")
	wantFindings(t, fixture.open().x9ShapeFindings(t), "C10: bringyour.MessageType.SidecarPush is a push MessageType")
}

func TestX9FailsOnAGvisorFreeJsTag(t *testing.T) {
	fixture := newFixture(t)
	fixture.writeSibling("connect/connect.go", "//go:build !js\n\n"+fixtureFiles["connect/connect.go"])
	wantFindings(t, fixture.open().x9ShapeFindings(t), "C17: connect's connect.go imports gVisor and is left out of the js build")

	fixture.writeSibling("connect/connect.go", "//go:build !connect_without_gvisor\n\n"+fixtureFiles["connect/connect.go"])
	wantFindings(t, fixture.open().x9ShapeFindings(t), "C17: connect's connect.go imports gVisor under a build constraint")
}

// A plant of one proto at main, then another at HEAD.
func plantConnectProto(t *testing.T, mainProto string, headProto string) *fixture {
	t.Helper()
	fixture := newFixture(t)
	fixture.writeSibling("connect/protocol/transfer.proto", "syntax = \"proto3\";\npackage bringyour;\n\n"+mainProto)
	fixture.commitConnect("connect's protocol at main")
	fixture.writeSibling("connect/protocol/transfer.proto", "syntax = \"proto3\";\npackage bringyour;\n\n"+headProto)
	return fixture
}

// A sidecar branch may have merged origin/main past the local main branch. The upstream
// retirement then stands, and even a later fetch cannot hide the field upstream added beside it.
func TestX9ReadsTheMainConnectMerged(t *testing.T) {
	fixture := plantConnectProto(t,
		"message Seal { bytes source = 1; }",
		"message Seal { reserved 1; reserved \"source\"; bytes target = 2; }")
	fixture.gitConnect("checkout", "-q", "-b", "upstream")
	fixture.commitConnect("Retire source and add target")
	fixture.gitConnect("branch", "sidecar")
	fixture.writeSibling("connect/protocol/next.proto", "syntax = \"proto3\"; message Next {}")
	fixture.commitConnect("Add a message after the merge")
	fixture.gitConnect("update-ref", "refs/remotes/origin/main", "HEAD")
	fixture.gitConnect("checkout", "-q", "sidecar")
	wantFindings(t, fixture.open().x9ProtoFindings(t))

	fixture.writeSibling("connect/protocol/transfer.proto", "syntax = \"proto3\"; package bringyour; message Seal { reserved 1; reserved \"source\"; }")
	wantFindings(t, fixture.open().x9ProtoFindings(t), "removes field bringyour.Seal.target = 2")
}

// A divergent origin/main, even if merged into the checkout, cannot displace a
// local main with fields of its own.
func TestX9KeepsMainWhenTheBranchesDiverge(t *testing.T) {
	fixture := newFixture(t)
	fixture.writeSibling("connect/protocol/transfer.proto", "syntax = \"proto3\"; package bringyour; message Seal { bytes source = 1; }")
	fixture.commitConnect("Add source on the local main branch")
	fixture.gitConnect("checkout", "-q", "-b", "sidecar", "main~1")
	fixture.writeSibling("connect/protocol/transfer.proto", "syntax = \"proto3\"; package bringyour; message Seal {}")
	fixture.commitConnect("Add a different Seal on the remote branch")
	fixture.gitConnect("update-ref", "refs/remotes/origin/main", "HEAD")
	wantFindings(t, fixture.open().x9ProtoFindings(t), "removes field bringyour.Seal.source = 1")
}

// Reserving a field in sidecar cannot authorize removing it while main still declares it.
func TestX9FailsOnASidecarOnlyRetirement(t *testing.T) {
	fixture := plantConnectProto(t, "message Seal { bytes source = 1; }", "message Seal { reserved 1; reserved \"source\"; }")
	wantFindings(t, fixture.open().x9ProtoFindings(t), "removes field bringyour.Seal.source = 1")
}

// A replacement cannot reuse either the name or the number, even if the other stays reserved.
func TestX9KeepsMainReservations(t *testing.T) {
	for _, entry := range []struct {
		head string
		want string
	}{
		{head: "reserved 1; bytes source = 2;", want: "drops reserved name bringyour.Seal.source"},
		{head: "reserved \"source\"; bytes target = 1;", want: "drops reserved field number 1 of bringyour.Seal"},
	} {
		fixture := plantConnectProto(t, "message Seal { reserved 1; reserved \"source\"; }", "message Seal { "+entry.head+" }")
		wantFindings(t, fixture.open().x9ProtoFindings(t), entry.want)
	}
}

func TestX9FailsOnARenumberedField(t *testing.T) {
	fixture := plantConnectProto(t, "message Seal {\n    bytes source = 1;\n}\n", "message Seal {\n    bytes source = 2;\n}\n")
	wantFindings(t, fixture.open().x9ProtoFindings(t), "connect's HEAD renumbers field bringyour.Seal.source from 1 to 2")
}

func TestX9FailsOnARetypedField(t *testing.T) {
	fixture := plantConnectProto(t, "message Seal {\n    bytes source = 1;\n}\n", "message Seal {\n    string source = 1;\n}\n")
	wantFindings(t, fixture.open().x9ProtoFindings(t), "connect's HEAD retypes field bringyour.Seal.source = 1")
}

func TestX9FailsOnARemovedEnumValue(t *testing.T) {
	fixture := plantConnectProto(t, "enum ProvideMode {\n    None = 0;\n    Network = 1;\n}\n", "enum ProvideMode {\n    None = 0;\n}\n")
	wantFindings(t, fixture.open().x9ProtoFindings(t), "connect's HEAD removes enum value bringyour.ProvideMode.Network = 1")
}

func TestX9FailsOnARemovedMessage(t *testing.T) {
	fixture := plantConnectProto(t, "message Seal {\n    bytes source = 1;\n}\n\nmessage Old {\n}\n", "message Seal {\n    bytes source = 1;\n}\n")
	wantFindings(t, fixture.open().x9ProtoFindings(t), "connect's HEAD removes message bringyour.Old")
}

// Additive is what D-REPO-5 allows: a new field, value, message and enum pass.
func TestX9AllowsAnAddedField(t *testing.T) {
	fixture := plantConnectProto(t,
		"message Seal {\n    bytes source = 1;\n}\n\nenum ProvideMode {\n    None = 0;\n}\n",
		"message Seal {\n    bytes source = 1;\n    bytes source_subject_client_id = 2;\n}\n\nmessage Window {\n}\n\nenum ProvideMode {\n    None = 0;\n    Service = 6;\n}\n\nenum Kind {\n    Unset = 0;\n}\n")
	wantFindings(t, fixture.open().x9ProtoFindings(t))
}

// With nothing to compare against, the rule cannot show anything additive, so it fails.
func TestX9FailsWithoutConnectsMain(t *testing.T) {
	fixture := newFixture(t)
	fixture.gitConnect("update-ref", "refs/remotes/origin/main", "HEAD")
	fixture.gitConnect("branch", "-m", "main", "trunk")
	wantFindings(t, fixture.open().x9ProtoFindings(t), "has no main branch")
}

func TestX9FailsOnC18BeforeC13(t *testing.T) {
	fixture := newFixture(t)
	fixture.writeSibling("connect/ip_egress_hook.go", "package connect\n\ntype EgressHook interface{}\n\ntype LocalUserNatSettings struct {\n\tFriendsAndFamilyEgress bool\n}\n")
	wantFindings(t, fixture.open().x9OrderFindings(t), "C18's marker FriendsAndFamilyEgress is in connect before C13's source_subject_client_id")

	fixture.writeSibling("connect/protocol/transfer.proto", "syntax = \"proto3\";\npackage bringyour;\n\nmessage StoredContract {\n    bytes source_subject_client_id = 1;\n}\n")
	wantFindings(t, fixture.open().x9OrderFindings(t))
}

func TestX9FailsOnConnectRequiringSidecar(t *testing.T) {
	fixture := newFixture(t)
	fixture.writeSibling("connect/go.mod", fixtureFiles["connect/go.mod"]+"\nrequire @module@ v0.0.0\n")
	wantFindings(t, fixture.open().x9ConnectRequireFindings(t), "connect's go.mod requires @module@")
}

// A branch build reports a landed marker with no default-off test, and passes.
func TestX9ReportsAMarkerWithNoDefaultOffTest(t *testing.T) {
	fixture := newFixture(t)
	fixture.writeSibling("connect/ip_mux_upgrade.go", "package connect\n\ntype UpgradeMux struct{}\n\nfunc (self *UpgradeMux) SetLocalZone() {}\n")
	repository := fixture.open()
	reports := x9Reports(repository)
	wantFindings(t, repository.x9DefaultOffReport(t))
	if !slices.ContainsFunc(*reports, func(line string) bool {
		return strings.Contains(line, "C14's marker SetLocalZone is in connect, and its default-off test TestUpgradeMuxLocalZoneNilKeepsTodaysBehavior is not in connect's tests")
	}) {
		t.Errorf("the report %v does not name C14's missing test", *reports)
	}
}

func TestX9ReadyForMainRefusesAMarkerWithNoDefaultOffTest(t *testing.T) {
	fixture := newFixture(t)
	fixture.writeSibling("connect/ip_mux_upgrade.go", "package connect\n\ntype UpgradeMux struct{}\n\nfunc (self *UpgradeMux) SetLocalZone() {}\n")
	wantFindings(t, fixture.open().x9ReadyForMainFindings(t, 0), "C14's marker SetLocalZone is in connect, and its default-off test")

	plantConnectTests(fixture, "ip_mux_upgrade_local_zone_test.go", "TestUpgradeMuxLocalZoneNilKeepsTodaysBehavior")
	wantFindings(t, fixture.open().x9ReadyForMainFindings(t, 0))
}

// Plants C3, C11, C12, C21 to C25 and C27, which M1 lands, and the default-off tests their rows require.
func plantM1ConnectRows(fixture *fixture) {
	fixture.writeSibling("connect/subprotocol.go", "package connect\n\ntype SubprotocolListenerOption struct{}\n\nfunc WithSubprotocolControlSource() SubprotocolListenerOption {\n\treturn SubprotocolListenerOption{}\n}\n")
	plantConnectTests(fixture, "subprotocol_source_test.go", "TestSourceRuleOptInsAreOffByDefault", "TestSubprotocolControlSourceDroppedWithoutOptIn", "TestDefaultClientP2pRouteTakesOnlyItsBoundPeer")
	fixture.writeSibling("connect/api/bringyour.yml", "info:\n  description: Sidecar's routes are documented in sidecar/api/sidecar.yml.\n")
	fixture.writeSibling("connect/SUBPROTOCOL.md", "The sidecar's one subprotocol is 21842.\n")
	fixture.writeSibling("connect/transfer_encrypt.go", "package connect\n\ntype EncryptionEventType int\n\nconst EncryptionEventPeerSessionLost EncryptionEventType = 1\n\ntype peerEncryptionSession struct{}\n\nfunc (self *peerEncryptionSession) handshakeRecordStale() bool {\n\treturn false\n}\n")
	fixture.writeSibling("connect/transfer_recovery.go", "package connect\n\ntype SendRecoveryStats struct {\n\tNothingDeliveredAckCount uint64\n}\n")
	fixture.writeSibling("connect/session.go", "package connect\n\ntype EncryptionSettings struct {\n\tKeyExchangeGroups []uint16\n}\n\ntype Client struct{}\n\nfunc (self *Client) SessionExporter() {}\n")
	plantConnectTests(fixture, "session_test.go", "TestEncryptionKeyExchangeGroupsUnsetKeepsDefault")
	fixture.writeSibling("connect/transfer_sealed_receipts.go", "package connect\n\nconst sequenceTlsProtocolSealedReceipts = \"planted/sequence/2\"\n")
}

// A renamed marker reads as a row not landed, so a row due by the gate fails.
func TestX9ReadyForMainRefusesARowDueWithNoMarker(t *testing.T) {
	fixture := newFixture(t)
	plantM1ConnectRows(fixture)
	fixture.writeSibling("connect/transfer.go", "package connect\n\ntype Peer struct{}\n\nfunc (self Peer) VerifiedClientKey() {}\n")
	wantFindings(t, fixture.open().x9ReadyForMainFindings(t, 1), "C15 is due by M1")
	wantFindings(t, fixture.open().x9ReadyForMainFindings(t, 0))
}

func TestX9ReadyForMainPassesAReadyConnect(t *testing.T) {
	fixture := newFixture(t)
	plantM1ConnectRows(fixture)
	fixture.writeSibling("connect/transfer.go", "package connect\n\ntype Peer struct{}\n\nfunc (self Peer) VerifiedClientPublicKey() {}\n")
	plantConnectTests(fixture, "transfer_peer_client_key_test.go", "TestPeerVerifiedClientKeyIsOffByDefault")
	wantFindings(t, fixture.open().x9ReadyForMainFindings(t, 1))
	wantFindings(t, fixture.open().x9ReadyForMainFindings(t, 4), "C5 is due by M4", "C6a is due by M4", "C8 is due by M4", "C13 is due by M4", "C14 is due by M4", "C16 is due by M4")
}
