//go:build !ios_extension && !sidecar_http && !js

// Exercise agent_wait's published declaration through the same admission used for a rendered turn.

package sidecar

import (
	"bytes"
	"strings"
	"testing"
)

// Single and multiple waits must both retain the published item type, minimum and uniqueness constraints.
func TestHarnessToolSchemaWaitStringLists(t *testing.T) {
	for _, strength := range []HarnessStrength{HarnessStrengthStrong, HarnessStrengthWeak} {
		offer := newHarnessToolAdmission(&InferRequest{Tools: []*InferTool{
			{Name: HarnessToolAgentWait, Schema: harnessAgentWaitSchema},
		}}, strength)
		schema := offer.schemas[HarnessToolAgentWait]
		if schema == nil {
			t.Fatalf("agent_wait has no compiled schema at strength %v", strength)
		}
		for _, row := range []struct {
			args string
			want string
		}{
			{args: `{"agent":"child"}`},
			{args: `{"agents":["alpha","beta"],"mode":"any","timeout_ms":0}`},
			{args: `{"mode":"all","agents":["first","second"]}`},
			{args: `{"agents":[]}`, want: `member "agents" must have at least 1 item`},
			{args: `{"agents":["child",false]}`, want: `item 2 must have type string`},
			{args: `{"agents":[null]}`, want: `item must have type string`},
			{args: `{"agents":"child"}`, want: `member "agents" must have type array`},
			{args: `{"agents":["synthetic-private","child","synthetic-private"]}`, want: `member "agents" must have unique items`},
			{args: `{"agents":["child","ch\u0069ld"]}`, want: `member "agents" must have unique items`},
			{args: `{"agents":["child"],"mode":"neither"}`, want: `one of "any", "all"`},
			{args: `{"agent":"child","timeout_ms":-1}`, want: "must be at least 0"},
		} {
			args := []byte(row.args)
			issue := schema.checkArguments(args, 0)
			if (row.want == "" && issue != "") || !strings.Contains(issue, row.want) || strings.Contains(issue, "synthetic-private") {
				t.Errorf("checking %s at strength %v, refusal %q, want %q", row.args, strength, issue, row.want)
			}
			if !bytes.Equal(args, []byte(row.args)) {
				t.Error("argument admission changed the request")
			}
		}
	}
}

// Unsupported shapes must still refuse the declaration, including when the unique flag would be a no-op.
func TestHarnessToolSchemaUniqueItemsVocabulary(t *testing.T) {
	for _, raw := range []string{
		`{"type":"array","items":{"type":"string"},"uniqueItems":"true"}`,
		`{"type":"array","items":{"type":"string"},"uniqueItems":1}`,
		`{"type":"array","items":{"type":"string"},"uniqueItems":null}`,
		`{"type":"array","uniqueItems":true}`,
		`{"type":"array","items":true,"uniqueItems":true}`,
		`{"type":"array","items":{"type":"integer"},"uniqueItems":true}`,
		`{"type":"array","items":{"type":["string","null"]},"uniqueItems":true}`,
		`{"type":"array","items":{"type":"object"},"uniqueItems":false}`,
		`{"type":"object","items":{"type":"string"},"uniqueItems":true}`,
		`{"items":{"type":"string"},"uniqueItems":true}`,
		`{"type":"array","items":{"type":"string"},"uniqueItems":true,"contains":true}`,
	} {
		value, ok := readHarnessToolSchemaJSON([]byte(raw))
		if !ok || compileHarnessToolSchema(value) != nil {
			t.Errorf("unsupported declaration %s", raw)
		}
	}
	for _, raw := range []string{
		`{"type":"object","properties":{"names":{"type":"array","items":{"type":"string"}}}}`,
		`{"type":"object","properties":{"names":{"type":"array","items":{"type":"string"},"uniqueItems":false}}}`,
	} {
		schema := testHarnessToolSchema(t, []byte(raw))
		if issue := schema.checkArguments([]byte(`{"names":["same","same"]}`), 0); issue != "" {
			t.Errorf("ordinary string list rejected duplicates with %q", issue)
		}
	}
}
