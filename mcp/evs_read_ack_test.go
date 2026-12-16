//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"encoding/json"
	"testing"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestMcpEvsMeterRelayAck(t *testing.T) {
	raw := func(value any) json.RawMessage {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	caps := func(name string, value any) map[string]any {
		return map[string]any{"extensions": map[string]any{name: value}}
	}
	full := caps(testEvsReadExtension, testEvsReadSettings())
	meta := testMcpLatestMeta()
	meta[gomcp.MetaKeyClientCapabilities] = full
	for method, offer := range map[string]json.RawMessage{
		"initialize":      raw(map[string]any{"protocolVersion": "2025-11-25", "capabilities": full}),
		"server/discover": raw(map[string]any{"_meta": meta}),
	} {
		check := NewMcpEvsReadAckCheck(method, offer)
		if check == nil || check(nil) || check(json.RawMessage("{")) ||
			NewMcpEvsReadAckCheck(method, nil) != nil || NewMcpEvsReadAckCheck("tools/list", offer) != nil {
			t.Fatalf("bad match for %s", method)
		}
		reply := map[string]any{"capabilities": full}
		if check(raw(reply)) {
			t.Fatal("accepted missing version")
		}
		if method == "initialize" {
			reply["protocolVersion"] = "2025-11-25"
		} else {
			reply["supportedVersions"] = []string{"2025-11-25"}
			if check(raw(reply)) {
				t.Fatal("accepted a different discovery version")
			}
			reply["supportedVersions"] = []string{"2026-07-28"}
		}
		if !check(raw(reply)) {
			t.Fatal("missed matching terms")
		}
		for _, wrong := range []any{
			nil,
			caps("other.example/evs-read", testEvsReadSettings()),
			caps(testEvsReadExtension, map[string]any{"requiredNullable": true}),
			caps(testEvsReadExtension, map[string]any{"requiredNullable": false, "unit": testEvsReadSettings()["unit"]}),
			caps(testEvsReadExtension, map[string]any{"requiredNullable": true, "unit": "content-length"}),
			caps(testEvsReadExtension, map[string]any{"requiredNullable": true, "unit": testEvsReadSettings()["unit"], "extra": true}),
		} {
			reply["capabilities"] = wrong
			if check(raw(reply)) {
				t.Fatalf("accepted inconsistent %s terms %v", method, wrong)
			}
		}
	}
}
