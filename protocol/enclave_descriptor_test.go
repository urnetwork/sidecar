// enclave.proto held to the numbers written here (ENC-M14-01): design_fence_test.go holds its declarations to
// testUnfencedFence, which moves with the design until the formats freeze, so this keeps the fields and values as
// written, in the order §11 writes them, and a change to both at once still fails. TestEnclaveRecordNumbersAgree
// holds the role's and cause's numbers to record.proto's EnclaveEntryBody, whose role and cause fields take them.

package protocol

import (
	"fmt"
	"slices"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"
)

const testEnclaveProtoPath = "protocol/enclave.proto"

// Each message's fields in declaration order.
var testEnclaveFields = map[protoreflect.Name][]string{
	"EnclaveBootstrap": {
		"1 enclave_id bytes", "2 incarnation uint64", "3 network_id bytes", "4 role EnclaveRole",
		"5 image_version string", "6 payload_root_sha256 bytes", "7 broker_url string", "8 sidecar_id bytes",
		"9 cloud string", "10 reopens_store bool",
	},
	"EnclaveCreateRequest": {
		"1 shape string", "2 provider_preference repeated string", "3 role EnclaveRole", "4 bootstrap bytes",
		"5 bootstrap_sha256 bytes", "6 decisions repeated bytes", "7 action bytes", "8 start_authority uint32",
	},
	"EnclaveView": {
		"1 enclave_id bytes", "2 incarnation uint64", "3 state EnclaveState", "4 state_ms int64", "5 shape string",
		"6 provider string", "7 label string", "8 price_per_hour uint64", "9 role EnclaveRole",
		"10 bootstrap_sha256 bytes", "11 unreachable bool", "12 failure string", "13 setup_host string",
		"14 setup_port uint32", "15 created_ms int64",
	},
	"EnclavePublicKeys": {
		"1 provisioning_public_key bytes", "2 ssh_host_public_key bytes", "3 identity_public_key bytes",
		"4 client_public_key bytes", "5 reader_public_key bytes",
	},
	"EnclaveEvidenceAnswer": {
		"1 evidence bytes", "2 gpu_evidence repeated bytes", "3 keys EnclavePublicKeys", "4 setup_statement Signed",
		"5 event_log bytes", "6 certificate_table bytes", "7 identity_public_key bytes",
		"8 vtpm_quote EnclaveVtpmQuote",
	},
	"EnclaveVtpmQuote": {
		"1 ak_certificate bytes", "2 ak_chain repeated bytes", "3 attest bytes", "4 signature bytes",
		"5 pcrs repeated EnclaveVtpmPcr",
	},
	"EnclaveVtpmPcr": {"1 index uint32", "2 value bytes"},
	"EnclaveProvisionBundle": {
		"1 auth_key string", "2 genesis_sha256 bytes", "3 head AuthPin", "4 enclave_settings bytes",
		"5 harness_config bytes", "6 sidecar_id bytes",
	},
	"EnclaveSetupStatement": {
		"1 enclave_id bytes", "2 incarnation uint64", "3 bootstrap_sha256 bytes", "4 payload_root_sha256 bytes",
		"5 keys_sha256 bytes", "6 evidence_sha256 bytes", "7 ssh_keys_sha256 bytes",
	},
	"EnclaveEvidenceRequest": {"1 nonce bytes", "2 offline_input bool", "3 egress bool"},
	"EnclaveEgressNow":       {"1 mode string", "2 exit string", "3 reason string"},
	"EnclaveEvidenceResult": {
		"1 answer EnclaveEvidenceAnswer", "2 bootstrap bytes", "3 mail_receiver_up bool", "4 search_up bool",
		"5 harness_serving bool", "6 cards_taken_over bool", "7 offline_input EnclaveOfflineInput",
		"9 mail_receiving bool", "10 egress EnclaveEgressNow",
	},
	"EnclaveSettingsRequest": {"1 sealed_bundle bytes"},
	"EnclaveSettingsResult":  {"1 sealed_bundle_sha256 bytes"},
	"EnclaveStoreHead":       {"1 repo_id bytes", "2 ref_id bytes", "3 version uint64", "4 chain bytes"},
	"EnclaveStoreLook":       {"1 after uint64", "2 read bool", "3 rows_sha256 bytes", "4 rows_from uint64"},
	"EnclaveStoreLookResult": {
		"1 signed_genesis bytes", "2 entries repeated bytes", "3 rows bytes", "4 pin AuthPin", "5 more bool",
		"6 heads repeated EnclaveStoreHead",
	},
	"EnclaveStoreReopen": {
		"1 network_id bytes", "2 genesis_sha256 bytes", "3 enclave_id bytes", "4 incarnation uint64", "5 sidecar_id bytes",
		"6 identity_key_sha256 bytes", "7 bootstrap_sha256 bytes", "8 evidence_sha256 bytes", "9 holder_sidecar_id bytes",
		"10 read AuthPin", "11 tip AuthPin", "12 heads repeated EnclaveStoreHead", "13 statements_sha256 bytes",
		"14 settings_sha256 bytes", "15 not_after_ms int64",
	},
	"EnclaveStoreOpen":        {"1 signed_reopen bytes", "2 statements repeated bytes", "3 sealed_settings bytes"},
	"EnclaveStoreOpenResult":  {"1 tip AuthPin", "2 refusal string"},
	"EnclaveModelOpen":        {"1 host string"},
	"EnclaveVmEvidencePost":   {"1 nonce bytes", "2 answer bytes"},
	"EnclaveVmEvidencePoll":   {"1 nonce bytes", "2 sealed_bundle bytes", "3 bootstrap bytes"},
	"EnclaveList":             {"1 enclaves repeated EnclaveView"},
	"EnclaveProvisionRequest": {"1 incarnation uint64", "2 bootstrap_sha256 bytes", "3 sealed_bundle bytes", "4 ready EnclaveReadyReport"},
	"EnclaveReadyReport":      {"1 role EnclaveRole", "2 host_key_verified bool", "3 harness_serving bool", "4 cards_taken_over bool", "5 mail_receiver_up bool", "6 search_up bool"},
	"EnclaveCatalogSection":   {"1 shapes repeated EnclaveCatalogShape"},
	"EnclaveCatalogShape":     {"1 provider string", "2 shape_id string", "3 cpu string", "4 label string", "5 hour_nano_usd int64", "6 region_claim string"},
}

// Each enum's values in declaration order, zero unspecified.
var testEnclaveValues = map[protoreflect.Name][]string{
	"EnclaveRole": {"0 ENCLAVE_ROLE_UNSPECIFIED", "1 ENCLAVE_ROLE_AGENTS", "2 ENCLAVE_ROLE_INDEXER"},
	"EnclaveState": {
		"0 ENCLAVE_STATE_UNSPECIFIED", "1 ENCLAVE_STATE_REQUESTED", "2 ENCLAVE_STATE_CREATING",
		"3 ENCLAVE_STATE_ATTESTING", "4 ENCLAVE_STATE_PROVISIONED", "5 ENCLAVE_STATE_JOINING", "6 ENCLAVE_STATE_RUNNING",
		"7 ENCLAVE_STATE_STOPPING", "8 ENCLAVE_STATE_STOPPED", "9 ENCLAVE_STATE_DELETING", "10 ENCLAVE_STATE_DELETED",
		"11 ENCLAVE_STATE_FAILED",
	},
	"EnclaveStopCause": {
		"0 ENCLAVE_STOP_CAUSE_UNSPECIFIED", "1 ENCLAVE_STOP_CAUSE_PERSON", "2 ENCLAVE_STOP_CAUSE_RUN",
		"3 ENCLAVE_STOP_CAUSE_BALANCE", "4 ENCLAVE_STOP_CAUSE_LOSS", "5 ENCLAVE_STOP_CAUSE_KEEPER",
		"6 ENCLAVE_STOP_CAUSE_AGE",
	},
	"EnclaveOfflineInput": {"0 ENCLAVE_OFFLINE_INPUT_UNSPECIFIED", "1 ENCLAVE_OFFLINE_INPUT_NONE", "2 ENCLAVE_OFFLINE_INPUT_TAKEN"},
}

// The one number each message keeps back: took_tainted's, whose word offline_input gives.
var testEnclaveReservations = map[protoreflect.Name]protoreflect.FieldNumber{"EnclaveEvidenceResult": 8}

// A field as listed: number, name, then its message's or enum's name or its kind, "repeated " first for a list.
func testEnclaveFieldLine(field protoreflect.FieldDescriptor) string {
	line := fmt.Sprintf("%d %s ", field.Number(), field.Name())
	if field.IsList() {
		line += "repeated "
	}
	switch {
	case field.Message() != nil:
		return line + string(field.Message().Name())
	case field.Enum() != nil:
		return line + string(field.Enum().Name())
	}
	return line + field.Kind().String()
}

// The fields and values as listed, each at its number in the order written, nothing else in the file: no oneof, no
// nested declaration, no reservation but the one listed, no proto3 optional, every enum's zero its unspecified value, and no attach
// origin, which harness.proto declares once (CONTRACTS C-46), and no record body, which record.proto does (C-26).
func TestEnclaveProtoDescriptors(t *testing.T) {
	file := testFile(t, testEnclaveProtoPath)
	messages := file.Messages()
	if messages.Len() != len(testEnclaveFields) {
		t.Errorf("%s declares %d messages, and %d are listed", testEnclaveProtoPath, messages.Len(), len(testEnclaveFields))
	}
	for i := range messages.Len() {
		message := messages.Get(i)
		want, ok := testEnclaveFields[message.Name()]
		if !ok {
			t.Errorf("%s is not listed", message.Name())
			continue
		}
		got := []string{}
		previous := protoreflect.FieldNumber(0)
		for j := range message.Fields().Len() {
			field := message.Fields().Get(j)
			got = append(got, testEnclaveFieldLine(field))
			if field.HasPresence() && field.Message() == nil {
				t.Errorf("%s.%s has explicit presence", message.Name(), field.Name())
			}
			if reserved := testEnclaveReservations[message.Name()]; reserved != 0 && previous+1 == reserved {
				previous = reserved
			}
			if field.Number() != previous+1 {
				t.Errorf("%s.%s is %d, after %d: numbers follow the order written", message.Name(), field.Name(), field.Number(), previous)
			}
			previous = field.Number()
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", message.Name(), got, want)
		}
		if message.Oneofs().Len() != 0 || message.Messages().Len() != 0 || message.Enums().Len() != 0 {
			t.Errorf("%s holds a oneof or nests a declaration", message.Name())
		}
		listedRanges := [][2]protoreflect.FieldNumber{}
		if number := testEnclaveReservations[message.Name()]; number != 0 {
			listedRanges = append(listedRanges, [2]protoreflect.FieldNumber{number, number + 1})
		}
		reservedRanges := [][2]protoreflect.FieldNumber{}
		for j := range message.ReservedRanges().Len() {
			reservedRanges = append(reservedRanges, message.ReservedRanges().Get(j))
		}
		if !slices.Equal(reservedRanges, listedRanges) || message.ReservedNames().Len() != 0 {
			t.Errorf("%s reserves numbers that aren't listed", message.Name())
		}
	}
	for _, name := range []protoreflect.Name{"AttachOrigin", "EnclaveAttachOrigin", "EnclaveRecordBody", "EnclaveEntryBody"} {
		if messages.ByName(name) != nil {
			t.Errorf("%s declares %s, which another file declares once", testEnclaveProtoPath, name)
		}
	}
	enums := file.Enums()
	if enums.Len() != len(testEnclaveValues) {
		t.Errorf("%s declares %d enums, and %d are listed", testEnclaveProtoPath, enums.Len(), len(testEnclaveValues))
	}
	for i := range enums.Len() {
		enum := enums.Get(i)
		want, ok := testEnclaveValues[enum.Name()]
		if !ok {
			t.Errorf("%s is not listed", enum.Name())
			continue
		}
		got := []string{}
		for j := range enum.Values().Len() {
			value := enum.Values().Get(j)
			got = append(got, fmt.Sprintf("%d %s", value.Number(), value.Name()))
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", enum.Name(), got, want)
		}
		if enum.Values().Len() == 0 || enum.Values().Get(0).Number() != 0 {
			t.Errorf("%s's first value is not its zero", enum.Name())
		}
	}
}

// The role's and cause's numbers are the ones EnclaveEntryBody's role and cause fields write (record.proto), so a
// device records an enclave event with the enum's own number.
func TestEnclaveRecordNumbersAgree(t *testing.T) {
	cases := []struct {
		name   string
		number int32
		want   int32
	}{
		{name: "agents", number: int32(EnclaveRole_ENCLAVE_ROLE_AGENTS), want: 1},
		{name: "indexer", number: int32(EnclaveRole_ENCLAVE_ROLE_INDEXER), want: 2},
		{name: "person", number: int32(EnclaveStopCause_ENCLAVE_STOP_CAUSE_PERSON), want: 1},
		{name: "run", number: int32(EnclaveStopCause_ENCLAVE_STOP_CAUSE_RUN), want: 2},
		{name: "balance", number: int32(EnclaveStopCause_ENCLAVE_STOP_CAUSE_BALANCE), want: 3},
		{name: "loss", number: int32(EnclaveStopCause_ENCLAVE_STOP_CAUSE_LOSS), want: 4},
		{name: "keeper", number: int32(EnclaveStopCause_ENCLAVE_STOP_CAUSE_KEEPER), want: 5},
		{name: "age", number: int32(EnclaveStopCause_ENCLAVE_STOP_CAUSE_AGE), want: 6},
	}
	for _, c := range cases {
		if c.number != c.want {
			t.Errorf("%s is %d, and EnclaveEntryBody writes %d", c.name, c.number, c.want)
		}
	}
	body := (&EnclaveEntryBody{}).ProtoReflect().Descriptor()
	for _, name := range []protoreflect.Name{"role", "cause"} {
		if field := body.Fields().ByName(name); field == nil || field.Kind() != protoreflect.Uint32Kind {
			t.Errorf("EnclaveEntryBody.%s is no longer the uint32 these numbers fill", name)
		}
	}
}
