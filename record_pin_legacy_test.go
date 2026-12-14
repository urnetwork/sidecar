//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// Compare an independent cold disk conversion against the exact v1 decoder.
func compareLegacyPinRows(t *testing.T, session *recordPinHost, reader *RecordReader, logId Id, raw string) {
	t.Helper()
	if err := reader.chain.writeFile(recordPinName(logId), []byte(raw)); err != nil {
		t.Fatal(err)
	}
	want, wantErr := readRecordPins(reader.chain, logId)
	candidate, err := session.cold(t.Context(), reader, logId)
	if candidate != nil {
		defer candidate.index.rows.Close()
	}
	if fmt.Sprint(err) != fmt.Sprint(wantErr) || errors.Is(err, ErrRecordChainCorrupt) != errors.Is(wantErr, ErrRecordChainCorrupt) {
		t.Fatalf("v1 disagreement on %d bytes: %v, wanted %v", len(raw), err, wantErr)
	}
	if wantErr != nil {
		if candidate != nil {
			t.Fatal("invalid document produced an index")
		}
		return
	}
	got, err := candidate.index.maps(t.Context())
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("v1 disagreement on %d bytes: %v %v, wanted %v", len(raw), err, got, want)
	}
}

func TestRecordPinLegacyAssignments(t *testing.T) {
	logId, raw := coldPinDocument(t, 5, 5)
	_, reader, session := testPinSession(t, logId)
	prefix := string(raw[:len(raw)-1])
	leaf := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{255}, 32))
	valid := `{"leaf":"` + leaf + `"}`
	for i, suffix := range []string{
		`,"writers":[{"seq":8}],"writers":[{},{},{},{},{}]}`,
		`,"writers":[{},{},{}],"writers":[{}],"writers":[{},{}],"writers":[{},{},{},{}]}`,
		`,"writers":[{},null],"writers":[{}]}`,
		`,"writers":[null],"writers":[` + valid + `,{}]}`,
		`,"streams":[{"version":4},null],"streams":[{},{"version":null},{}]}`,
		`,"streams":[],"streams":[{}],"writers":null,"writers":[` + valid + `]}`,
		`,"writers":[{"leaf":"YQ=="},{"leaf":"Yg=="}],"writers":[` + valid + `]}`,
		`,"writers":[{"leaf":"A"}],"writers":null}`,
		`,"writers":[{"leaf":[null,256]}],"writers":[]}`,
		`,"writers":[{"seq":18446744073709551616}],"writers":[]}`,
		`,"writers":[{"seq":-0}]}`,
		`,"streams":[{"version":01}]}`,
		`,"streams":[{"version":1e0}]}`,
		`,"writers":[{"seq":null,"leaf":null,"leaf":"` + leaf + `"}]}`,
		`,"writers":[{"seq":null,"leaf":"` + strings.ReplaceAll(leaf, "/", `\/`) + `"}]}`,
		`,"writers":[{"leaf":"YQ==\u000a"}],"writers":[` + valid + `]}`,
		`,"writers":[{"leaf":"YQ==\u000aAA=="}],"writers":[]}`,
		`,"writers":[{"other":0}],"writers":[]}`,
		`,"writers":[{"leaf":"YQ==","sidecar_id":"00000000-0000-0000-0000-000000000000"},` + valid + `]}`,
		`,"writers":null,"writers":[{}]}`,
		`,"writers":[],"writers":[{}]}`,
		`,"version":-5,"version":1,"VERSION":null}`,
		`,"log_id":null}`, `,"log-id":null}`, `,"logId":null}`,
		`,"writers":[null,]}`, `,"streams":[{},]}`, `,"streams":[{"version":4,}]}`,
		`}`, `} ]suffix`, `}}junk`, `}x`, `}{}`, `}` + "\x00", `}` + "\n\t  ",
	} {
		t.Logf("assignment case %d", i)
		compareLegacyPinRows(t, session, reader, logId, prefix+suffix)
	}
	for _, doc := range []string{
		fmt.Sprintf(` { "sTrEaMs" : [ {"\u0073\u0069\u0064\u0065\u0063\u0061\u0072\u005f\u0069\u0064":"%s","Version":6} ], "LOG_ID":"%s","ver\u0073ion":1 }`, Id{5}, logId),
		fmt.Sprintf(`{"writerſ":[%s,%s],"log_id":"%s","version":1}`, valid, valid, logId),
		fmt.Sprintf(`{"writers":[{"leaf":"%s","seq":8},{"leaf":"%s","seq":2}],"version":1,"log_id":"%s"}`, leaf, leaf, logId),
		strings.Replace(string(raw), `"version":1`, `"version":-9223372036854775808,"version":1`, 1),
		strings.Replace(string(raw), `"sidecar_id"`, `"sidecar-id"`, 1),
		strings.Replace(string(raw), logId.String(), `\u0061`+logId.String()[1:], 1),
		"", "{}", "null", "[]", "123", "{",
	} {
		compareLegacyPinRows(t, session, reader, logId, doc)
	}
}

func TestRecordPinLegacyLeafReuse(t *testing.T) {
	initial := bytes.Repeat([]byte{0xf1}, 32)
	nulls := "[" + strings.Repeat("null,", 31) + "null]"
	for n := 0; n <= 34; n++ {
		encoded := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(n + 1)}, n))
		for _, width := range []int{0, 1, 7, 8, 63, 64, 65, 256} {
			for _, cut := range []int{0, min(3, len(encoded)), min(4, len(encoded)), min(8, len(encoded)), len(encoded)} {
				leaf := encoded[:cut] + strings.Repeat("\n", width) + encoded[cut:]
				quoted, err := json.Marshal(leaf)
				if err != nil {
					t.Fatal(err)
				}
				values := []string{string(quoted), nulls}
				slot := recordPinSlot{Present: true, Length: 32}
				copy(slot.Leaf[:], initial)
				want := &recordPinWriterHead{Leaf: bytes.Clone(initial)}
				for _, value := range values {
					if err := json.Unmarshal([]byte(`{"leaf":`+value+"}"), want); err != nil {
						t.Fatal(err)
					}
					parse := &recordPinJSON{ctx: t.Context(), in: bufio.NewReader(strings.NewReader(value)), invalid: ErrRecordChainCorrupt}
					parse.leaf(&slot)
					if parse.err != nil || int(slot.Length) != min(len(want.Leaf), 33) || !bytes.Equal(slot.Leaf[:min(len(want.Leaf), 32)], want.Leaf[:min(len(want.Leaf), 32)]) {
						t.Fatalf("n=%d breaks=%d at=%d: %v, got %x, wanted %x", n, width, cut, parse.err, slot.Leaf, want.Leaf)
					}
				}
			}
		}
	}
}

func TestRecordPinLegacyLongInputs(t *testing.T) {
	logId, raw := coldPinDocument(t, 2, 2)
	_, reader, session := testPinSession(t, logId)
	prefix := string(raw[:len(raw)-1])
	nulls := "[" + strings.Repeat("null,", 31) + "null]"
	for _, first := range []string{
		`"` + strings.Repeat("AQID", 256*1024+1) + `"`,
		`"YWJj` + strings.Repeat(`\n`, 512*1024) + `"`,
		`"YWJj` + strings.Repeat(`\r`, blobChunkByteCount) + `!"`,
		`[` + strings.Repeat("245,", 32*1024) + `null]`,
		`[1,2,3]`, `[255,null,null]`, `""`, `null`, `[]`,
	} {
		compareLegacyPinRows(t, session, reader, logId, prefix+`,"writers":[{"leaf":`+first+`,"leaf":`+nulls+`}]}`)
	}
	for _, suffix := range []string{
		`,"` + strings.Repeat("x", blobChunkByteCount) + `":1}`,
		`,"version":` + strings.Repeat("9", blobChunkByteCount) + "}",
		`,"streams":[` + strings.Repeat("{},", 4096) + `{}],"streams":[{}],"streams":[{},{},{}]}`,
	} {
		compareLegacyPinRows(t, session, reader, logId, prefix+suffix)
	}
}

// The old decoder panics only when a null row survives to reduction.
// The host now reports corruption and publishes nothing.
func TestRecordPinLegacySurvivingNull(t *testing.T) {
	logId, raw := coldPinDocument(t, 2, 2)
	_, reader, session := testPinSession(t, logId)
	for _, suffix := range []string{`,"streams":[null]}`, `,"writers":[{},null]}`} {
		doc := string(raw[:len(raw)-1]) + suffix
		if err := reader.chain.writeFile(recordPinName(logId), []byte(doc)); err != nil {
			t.Fatal(err)
		}
		if err := reader.Sync(t.Context(), logId); !errors.Is(err, ErrRecordChainCorrupt) || reader.readLog(logId).pins != nil || len(session.owned) != 0 {
			t.Fatalf("surviving null row: %v", err)
		}
	}
}

func TestRecordPinLegacyScratchFault(t *testing.T) {
	logId, raw := coldPinDocument(t, 2, 2)
	_, _, session := testPinSession(t, logId)
	fault := errors.New("positional staging failed")
	session.scratch.SidecarStore = &recordPinWriteProbe{SidecarStore: session.scratch.SidecarStore, createErr: fault}
	input := BlobOf(append([]byte(" "), raw...))
	defer input.Close()
	err := session.legacyRows(t.Context(), input, logId)(func(mergeOrderRow) error {
		t.Fatal("staging exposed a partial row")
		return nil
	})
	if !errors.Is(err, fault) || errors.Is(err, ErrRecordChainCorrupt) {
		t.Fatalf("local failure was misclassified: %v", err)
	}
}

// Whitespace lookahead can refill independently of read.
func TestRecordPinLegacyWhitespaceCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	in := bufio.NewReaderSize(strings.NewReader(strings.Repeat(" ", 512)), 16)
	if _, err := in.Peek(1); err != nil {
		t.Fatal(err)
	}
	cancel()
	parse := &recordPinJSON{ctx: ctx, in: in, invalid: ErrRecordChainCorrupt}
	if parse.next() != 0 || !errors.Is(parse.err, context.Canceled) {
		t.Fatalf("lookahead: %v", parse.err)
	}
}
