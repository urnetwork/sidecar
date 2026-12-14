//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestConfigProjectionBlobPageSpillsBeforeTheValueEnds(t *testing.T) {
	store := newEvsTestStore(t)
	const rowsByteCount = 3 * 1024 * 1024
	const encodedByteCount = rowsByteCount / 3 * 4
	chain := `"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="`
	migrationId := NewId()
	prefix := `{"rows":["`
	suffix := `"],"genesis":"Z2VuZXNpcw==","entries":["ZW50cnk="],"more":true,"tip":{"n":3,"chain":` + chain +
		`},"hosted_authority":{"migration_id":"` + migrationId.String() + `","stopped":{"n":2,"chain":` + chain + `}}}`
	encoded := &configProjectionTestBody{
		remaining: encodedByteCount,
		checkAt:   encodedByteCount - 256*1024,
		check: func() {
			if blobTestChunkFiles(t, store) == 0 {
				t.Fatal("the receiver read ahead of its sealed staging")
			}
		},
	}
	body := io.MultiReader(strings.NewReader(prefix), encoded, strings.NewReader(suffix))
	page, err := DecodeConfigProjectionBlobs(body, store, int64(len(prefix)+encodedByteCount+len(suffix)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = page.Close() })
	if page.EntryCount() != 1 || !page.More || page.Tip.GetVersion() != 3 || page.HostedAuthority == nil ||
		page.HostedAuthority.MigrationId != migrationId || page.HostedAuthority.Stopped.GetVersion() != 2 {
		t.Fatal("the indexed page lost its projection metadata")
	}
	genesis, err := page.Genesis()
	requireConfigProjectionBlob(t, genesis, err, "genesis")
	entry, err := page.Entry(0)
	requireConfigProjectionBlob(t, entry, err, "entry")
	digest := sha256.New()
	var zeros [4 * 1024]byte
	for range rowsByteCount / len(zeros) {
		_, _ = digest.Write(zeros[:])
	}
	rows, err := page.OpenRows([sha256.Size]byte(digest.Sum(nil)))
	if err != nil || rows.Size() != rowsByteCount {
		t.Fatalf("the expected base rows were absent: %v", err)
	}
	var end [16]byte
	if _, err := rows.ReadAt(end[:], rows.Size()-int64(len(end))); err != nil || !bytes.Equal(end[:], zeros[:len(end)]) {
		t.Fatalf("the indexed rows differ at the end: %v", err)
	}
	if err := page.Close(); err != nil || blobTestChunkFiles(t, store) != 0 {
		t.Fatalf("the closed page left staged chunks: %v", err)
	}
}

func TestConfigProjectionBlobPageDiscardsIncompleteReplies(t *testing.T) {
	store := newEvsTestStore(t)
	const encodedByteCount = 512 * 1024
	prefix, suffix := `{"entries":["`, `"],"rows":null}`
	body := func(end string) io.Reader {
		return io.MultiReader(strings.NewReader(prefix), &configProjectionTestBody{remaining: encodedByteCount}, strings.NewReader(end))
	}
	limit := int64(len(prefix) + encodedByteCount + len(suffix))
	if page, err := DecodeConfigProjectionBlobs(body(suffix+" "), store, limit); page != nil || !errors.Is(err, ErrBlobTooLarge) {
		t.Fatalf("the receiver accepted a reply past the wire limit: %v", err)
	}
	if page, err := DecodeConfigProjectionBlobs(body(`"],"rows":null,"hosted_authority":`), store, limit+512); page != nil || err == nil {
		t.Fatal("the receiver accepted a reply cut before its receipt")
	}
	if count := blobTestChunkFiles(t, store); count != 0 {
		t.Fatalf("refused pages left %d scratch chunks", count)
	}
}

func TestConfigProjectionBlobPageMatchesLocalReplyFields(t *testing.T) {
	store := newEvsTestStore(t)
	const chain = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	extension := strings.Repeat("x", 512*1024)
	body := `{"a future extension with a long Unicode 雪 field name":{"nested":[null,-22.5e+23,"\u2603","` + extension +
		`"]},"genesis":"b2xk","GEnESIs":"bmV3","entries":["b2xk"],"entries":null,"ENTRIES":["ZW50cnk="],"rows":[],` +
		`"tip":{"n":5,"metadata":false},"TIP":{"n":null,"chain":"` + chain + `"},"more":true,"more":null}`
	legacy := &sidecarConfigProjectionReply{}
	if err := json.Unmarshal([]byte(body), legacy); err != nil {
		t.Fatal(err)
	}
	page, err := decodeLocalConfigProjectionBlobs(strings.NewReader(body), store, int64(len(body)), false)
	if err != nil {
		t.Fatal(err)
	}
	defer page.Close()
	genesis, err := page.Genesis()
	requireConfigProjectionBlob(t, genesis, err, string(legacy.Genesis))
	if page.EntryCount() != len(legacy.Entries) || page.More != legacy.More ||
		page.Tip.GetVersion() != legacy.Tip.N || !bytes.Equal(page.Tip.GetChain(), legacy.Tip.Chain) {
		t.Fatal("local projection metadata changed during streaming")
	}
	entry, err := page.Entry(0)
	requireConfigProjectionBlob(t, entry, err, string(legacy.Entries[0]))
}

func TestConfigProjectionBlobPageMatchesLegacyNumericByteArrays(t *testing.T) {
	store := newEvsTestStore(t)
	pin := strings.Repeat("null,", 31) + "null"
	body := `{"genesis":"AAHI/w==","genesis":[null,2],"GENESIS":[null,null,null,0,null],` +
		`"entries":["ZW50cnk=",[1,2,3],[255,null,7]],"ENTRIES":[[null,250]],` +
		`"entries":[[null,null,null,null,null],[null,9,null],[null,null,null],"YW5vdGhlcg==",null],` +
		`"rows":[[40,0,255],"cm93"],"ROWS":[[null]],"rows":[[null,null,null,7],[null,null,null],[]],` +
		`"tip":{"n":5,"chain":[255,` + pin + `]},"TIP":{"chain":[null]},"tip":{"chain":[` + pin + `]}}`
	legacy := &sidecarConfigProjectionReply{}
	if err := json.Unmarshal([]byte(body), legacy); err != nil {
		t.Fatal(err)
	}
	limit := int64(len(body))
	page, err := decodeLocalConfigProjectionBlobs(strings.NewReader(body), store, limit, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = page.Close() })
	genesis, err := page.Genesis()
	requireConfigProjectionBlob(t, genesis, err, string(legacy.Genesis))
	if page.EntryCount() != len(legacy.Entries) || page.Tip.GetVersion() != legacy.Tip.N ||
		!bytes.Equal(page.Tip.GetChain(), legacy.Tip.Chain) {
		t.Fatal("the local byte arrays changed the projection metadata")
	}
	for i, want := range legacy.Entries {
		entry, err := page.Entry(i)
		requireConfigProjectionBlob(t, entry, err, string(want))
	}
	for _, want := range legacy.Rows {
		rows, err := page.OpenRows(sha256.Sum256(want))
		requireConfigProjectionBlob(t, rows, err, string(want))
	}
	if err := page.Close(); err != nil || blobTestChunkFiles(t, store) != 0 {
		t.Fatalf("closing the projection left scratch data: %v", err)
	}
	if page, err := decodeLocalConfigProjectionBlobs(strings.NewReader(body+" "), store, limit, false); page != nil || !errors.Is(err, ErrBlobTooLarge) {
		t.Fatalf("the receiver accepted a numeric projection past the reply limit: %v", err)
	}
	if count := blobTestChunkFiles(t, store); count != 0 {
		t.Fatalf("the over-limit reply left %d scratch chunks", count)
	}
	if page, err := DecodeConfigProjectionBlobs(strings.NewReader(`{"genesis":[1]}`), store, limit); page != nil || err == nil {
		t.Fatal("a strict hosted projection accepted a legacy numeric byte array")
	}
}

func TestConfigProjectionBlobPageSpillsWhileReadingLegacyNumericBytes(t *testing.T) {
	store := newEvsTestStore(t)
	const prefix, suffix, value = `{"rows":[[`, `0]],"entries":[]}`, "255,"
	const valueCount = 2 * blobChunkByteCount
	const encodedBytes = valueCount * len(value)
	values := &configProjectionTestBody{
		remaining: encodedBytes,
		pattern:   value,
		checkAt:   encodedBytes / 4,
		check: func() {
			if blobTestChunkFiles(t, store) == 0 {
				t.Fatal("the receiver read ahead of its sealed numeric staging")
			}
		},
	}
	body := io.MultiReader(strings.NewReader(prefix), values, strings.NewReader(suffix))
	page, err := decodeLocalConfigProjectionBlobs(body, store, int64(len(prefix)+encodedBytes+len(suffix)), false)
	if err != nil {
		t.Fatal(err)
	}
	defer page.Close()
	if values.check != nil {
		t.Fatal("the receiver did not reach the spill checkpoint")
	}
	digest := sha256.Sum256(append(bytes.Repeat([]byte{255}, valueCount), 0))
	rows, err := page.OpenRows(digest)
	if err != nil || rows.Size() != int64(valueCount+1) {
		t.Fatalf("the staged numeric rows are missing or short: %v", err)
	}
}

func TestConfigProjectionBlobPageRepeatedPrefixesDoNotRewriteInheritedData(t *testing.T) {
	const inheritedSize = 5 * blobChunkByteCount
	inherited := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{113}, inheritedSize))
	body := `{"genesis":"` + inherited + `","rows":["YWJj","` + inherited + `"]` +
		strings.Repeat(`,"genesis":[null],"rows":[[null]]`, 64) +
		`,"genesis":[null,null],"rows":[[null,null],[null]]}`
	for _, test := range []struct {
		name        string
		genesisOnly bool
	}{
		{name: "projection"},
		{name: "successor proof", genesisOnly: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := newEvsTestStore(t)
			counting := &configProjectionCountingStore{SidecarStore: scratchStoreOf(store)}
			page, err := decodeLocalConfigProjectionBlobs(strings.NewReader(body), counting, int64(len(body)), test.genesisOnly)
			if err != nil {
				t.Fatal(err)
			}
			defer page.Close()
			genesis, err := page.Genesis()
			requireConfigProjectionBlob(t, genesis, err, "qq")
			if !test.genesisOnly {
				for _, want := range []string{"ab", "q"} {
					rows, err := page.OpenRows(sha256.Sum256([]byte(want)))
					requireConfigProjectionBlob(t, rows, err, want)
				}
			}
			// The final values are tiny. Each inherited field should be staged
			// once, with room here for the indexes and encoded base64 overhead.
			if 3*int64(len(body)) < counting.byteCount {
				t.Fatalf("a %d-byte reply wrote %d scratch bytes", len(body), counting.byteCount)
			}
			if err := page.Close(); err != nil || blobTestChunkFiles(t, store) != 0 {
				t.Fatalf("closing the projection left scratch data: %v", err)
			}
		})
	}
}

type configProjectionCountingStore struct {
	SidecarStore
	byteCount int64
}

func (self *configProjectionCountingStore) Create(name string) (SidecarStoreWriter, error) {
	writer, err := self.SidecarStore.Create(name)
	if err != nil {
		return nil, err
	}
	return &configProjectionCountingWriter{SidecarStoreWriter: writer, store: self}, nil
}

type configProjectionCountingWriter struct {
	SidecarStoreWriter
	store *configProjectionCountingStore
}

func (self *configProjectionCountingWriter) Write(p []byte) (int, error) {
	n, err := self.SidecarStoreWriter.Write(p)
	self.store.byteCount += int64(n)
	return n, err
}

func TestConfigProjectionBlobPageRefusesMalformedLocalFraming(t *testing.T) {
	store := newEvsTestStore(t)
	for _, body := range []string{
		`{"extra":{"nested":[null,]}}`,
		`{"genesis":"` + strings.Repeat("A", 1020) + `YQ==YQ=="}`,
		`{"genesis":[-1]}`,
		`{"entries":[[1,256]]}`,
		`{"rows":[[0,01]]}`,
		`{"rows":[[0,] ]}`,
		`{"entries":[[0,null`,
		`{"tip":{"n":5,"chain":[1e2]}}`,
		`{"tip":{"n":5,"chain":[0,1.0]}}`,
		`{"tip":{"n":5,"chain":[true]}}`,
	} {
		reply := &sidecarConfigProjectionReply{}
		if err := json.Unmarshal([]byte(body), reply); err == nil {
			t.Fatal("the legacy route accepted the malformed fixture")
		}
		if page, err := decodeLocalConfigProjectionBlobs(strings.NewReader(body), store, int64(len(body)), false); page != nil || err == nil {
			t.Fatal("the streamed route accepted malformed local framing")
		}
	}
	if count := blobTestChunkFiles(t, store); count != 0 {
		t.Fatalf("refused framing left %d scratch chunks", count)
	}
}

func requireConfigProjectionBlob(t *testing.T, data BlobSource, err error, want string) {
	t.Helper()
	if err != nil || data == nil || data.Size() != int64(len(want)) {
		t.Fatalf("the indexed message is missing: %v", err)
	}
	content := make([]byte, len(want))
	if err := recordReadFull(data, content, 0); err != nil || string(content) != want {
		t.Fatalf("the indexed message differs: %v", err)
	}
}

type configProjectionTestBody struct {
	remaining int
	checkAt   int
	check     func()
	pattern   string
	position  int
}

func (self *configProjectionTestBody) Read(p []byte) (int, error) {
	if self.check != nil && self.remaining < self.checkAt {
		self.check()
		self.check = nil
	}
	if self.remaining == 0 {
		return 0, io.EOF
	}
	size := min(len(p), self.remaining)
	pattern := self.pattern
	if len(pattern) == 0 {
		pattern = "A"
	}
	for i := range p[:size] {
		p[i] = pattern[(self.position+i)%len(pattern)]
	}
	self.remaining -= size
	self.position += size
	return size, nil
}
