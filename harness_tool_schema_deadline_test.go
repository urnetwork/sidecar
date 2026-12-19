//go:build !ios_extension && !sidecar_http && !js

// Admission and direct tool decoding for the published child deadline.
package sidecar

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// The optional field must preserve the launcher's clock and the complete request.
func TestHarnessToolSchemaLaunchDeadline(t *testing.T) {
	const base = `{"name":"reader","model":"m","instructions":"Check the notes"`
	for _, strength := range []HarnessStrength{HarnessStrengthStrong, HarnessStrengthWeak} {
		offered := newHarnessToolAdmission(&InferRequest{Tools: []*InferTool{
			{Name: HarnessToolAgentLaunch, Schema: harnessAgentLaunchSchema},
		}}, strength)
		schema := offered.schemas[HarnessToolAgentLaunch]
		if schema == nil {
			t.Fatalf("missing launch schema at strength %v", strength)
		}
		for _, row := range []struct {
			value string
			want  string
		}{
			{},
			{value: `"2036-02-29T04:05:06Z"`, want: "2036-02-29T04:05:06Z"},
			{value: `"2036-02-29T09:35:06.123456789+05:30"`, want: "2036-02-29T04:05:06.123456789Z"},
			{value: `"2036-02-28T20:05:06-08:00"`, want: "2036-02-29T04:05:06Z"},
			{value: `"2036-02-29T04:05:06\u005a"`, want: "2036-02-29T04:05:06Z"},
			{value: `"synthetic-private"`}, {value: `""`}, {value: "null"}, {value: "true"}, {value: "1"}, {value: "[]"},
			{value: `"0001-01-01T00:00:00Z"`}, {value: `"0001-01-01T01:00:00+01:00"`},
			{value: `"2035-02-29T04:05:06Z"`}, {value: `"2036-02-29T04:05:06"`},
			{value: `"2036-02-29T4:05:06Z"`}, {value: `"2036-02-29T04:05:06,123Z"`},
			{value: `"2036-02-29T04:05:06+24:00"`}, {value: `"2036-02-29T04:05:06-05:60"`},
			{value: `"2036-02-29T04:05:06Zsynthetic-private"`},
		} {
			text := base
			if row.value != "" {
				text += `,"deadline":` + row.value
			}
			text += "}"
			args := []byte(text)
			issue := schema.checkArguments(args, 0)
			var in harnessAgentLaunchIn
			err := harnessDesignArgs(args, &in)
			valid := row.value == "" || row.want != ""
			if (issue == "") != valid || (err == nil) != valid || strings.Contains(issue, "synthetic-private") || (err != nil && strings.Contains(err.Error(), "synthetic-private")) {
				t.Errorf("deadline %s admission %q, decode %v", row.value, issue, err)
			}
			at := time.Time(in.Deadline)
			if valid && (row.want == "" && !at.IsZero() || row.want != "" && at.UTC().Format(time.RFC3339Nano) != row.want) {
				t.Errorf("deadline %s decoded as %v", row.value, at)
			}
			if !bytes.Equal(args, []byte(text)) {
				t.Error("admission changed launch arguments")
			}
		}
	}
}

// The date-time keyword never authorizes another format, shape or unknown keyword.
func TestHarnessToolSchemaDeadlineVocabulary(t *testing.T) {
	for _, raw := range []string{
		`{"format":"date-time"}`,
		`{"type":"object","format":"date-time"}`,
		`{"type":["string","null"],"format":"date-time"}`,
		`{"type":["string"],"format":"date-time"}`,
		`{"type":"string","format":"date"}`,
		`{"type":"string","format":true}`,
		`{"type":"string","format":null}`,
		`{"type":"string","format":{"value":"date-time"}}`,
		`{"type":"string","format":"date-time","other":true}`,
	} {
		value, ok := readHarnessToolSchemaJSON([]byte(raw))
		if !ok || compileHarnessToolSchema(value) != nil {
			t.Errorf("unsupported declaration %s", raw)
		}
	}
}
