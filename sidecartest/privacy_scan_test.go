package sidecartest

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	"mime/quotedprintable"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
	"unicode/utf16"
	"weak"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
)

// Deterministic filler, so a property run repeats.
func privacyFiller(seed uint64, byteCount int) []byte {
	random := rand.New(rand.NewChaCha8([32]byte{byte(seed), byte(seed >> 8)}))
	filler := make([]byte, byteCount)
	for index := range filler {
		// printable, so a text form is as embedded as in a log line
		filler[index] = byte(0x20 + random.IntN(0x5f))
	}
	return filler
}

func utf16Bytes(text string, bigEndian bool) []byte {
	out := []byte{}
	for _, unit := range utf16.Encode([]rune(text)) {
		if bigEndian {
			out = append(out, byte(unit>>8), byte(unit))
		} else {
			out = append(out, byte(unit), byte(unit>>8))
		}
	}
	return out
}

func wantFound(t *testing.T, findings []*PrivacyFinding, label string, form string, what string) {
	t.Helper()
	for _, finding := range findings {
		if finding.Needle == label && (form == "" || finding.Form == form) {
			return
		}
	}
	t.Errorf("%s: %s as %s not found in %v", what, label, form, findings)
}

// The self-test §22.7 asks of the scan, as a property: every form a canary's bytes or text can take,
// embedded at every offset of a log line, is found, and each finding says the form and where.
func TestScanFindsEveryFormOfACanaryAtEveryOffset(t *testing.T) {
	encodings := []struct {
		form   string
		encode func(body []byte, text string) []byte
	}{
		{form: "raw", encode: func(body []byte, text string) []byte { return body }},
		{form: "raw", encode: func(body []byte, text string) []byte { return []byte(text) }},
		{form: "raw", encode: func(body []byte, text string) []byte { return []byte(strings.ToUpper(text)) }},
		{form: "hex", encode: func(body []byte, text string) []byte { return []byte(hex.EncodeToString(body)) }},
		{form: "hex", encode: func(body []byte, text string) []byte { return []byte(strings.ToUpper(hex.EncodeToString(body))) }},
		{form: "hex", encode: func(body []byte, text string) []byte { return []byte(hex.EncodeToString([]byte(text))) }},
		{form: "base64", encode: func(body []byte, text string) []byte { return []byte(base64.StdEncoding.EncodeToString(body)) }},
		{form: "base64", encode: func(body []byte, text string) []byte { return []byte(base64.RawStdEncoding.EncodeToString(body)) }},
		{form: "base64", encode: func(body []byte, text string) []byte {
			return []byte(base64.StdEncoding.EncodeToString(append([]byte("x"), body...)))
		}},
		{form: "base64", encode: func(body []byte, text string) []byte {
			return []byte(base64.StdEncoding.EncodeToString(append([]byte("xy"), body...)))
		}},
		{form: "base64", encode: func(body []byte, text string) []byte { return []byte(base64.StdEncoding.EncodeToString([]byte(text))) }},
		{form: "base64url", encode: func(body []byte, text string) []byte { return []byte(base64.RawURLEncoding.EncodeToString(body)) }},
		{form: "base64url", encode: func(body []byte, text string) []byte {
			return []byte(base64.URLEncoding.EncodeToString(append([]byte("xy"), body...)))
		}},
		{form: "base32", encode: func(body []byte, text string) []byte { return []byte(base32.StdEncoding.EncodeToString(body)) }},
		{form: "base32", encode: func(body []byte, text string) []byte {
			return []byte(strings.ToLower(base32.StdEncoding.EncodeToString(append([]byte("x"), body...))))
		}},
		{form: "base32", encode: func(body []byte, text string) []byte {
			return []byte(base32.StdEncoding.EncodeToString(append([]byte("xy"), body...)))
		}},
		{form: "base32", encode: func(body []byte, text string) []byte {
			return []byte(base32.StdEncoding.EncodeToString(append([]byte("xyz"), body...)))
		}},
		{form: "base32", encode: func(body []byte, text string) []byte {
			return []byte(base32.StdEncoding.EncodeToString(append([]byte("wxyz"), body...)))
		}},
		{form: "base32hex", encode: func(body []byte, text string) []byte {
			return []byte(base32.HexEncoding.EncodeToString(append([]byte("wx"), body...)))
		}},
		{form: "percent", encode: func(body []byte, text string) []byte { return []byte(url.QueryEscape(string(body))) }},
		{form: "percent", encode: func(body []byte, text string) []byte { return []byte(url.PathEscape(string(body))) }},
		{form: "utf-16le", encode: func(body []byte, text string) []byte { return utf16Bytes(text, false) }},
		{form: "utf-16be", encode: func(body []byte, text string) []byte { return utf16Bytes(text, true) }},
	}
	capture := NewPrivacyCapture()
	text := capture.CanaryText("field")
	body, err := canaryTextEncoding.DecodeString(text)
	if err != nil || len(body) != DefaultPrivacyCaptureSettings().CanaryByteCount || len(text) != 52 {
		t.Fatalf("canary text %q: %v", text, err)
	}
	for index, encoding := range encodings {
		leaked := encoding.encode(body, text)
		for offset := 0; offset < 9; offset += 1 {
			filler := privacyFiller(uint64(index*16+offset), 40)
			line := append(append(bytes.Clone(filler[:offset]), leaked...), filler[offset:]...)
			found := NewPrivacyCapture()
			found.needles = capture.needles
			found.Add(PrivacyClassLog, "log", line)
			// two forms can be the same bytes, base64 and base64url where neither's own characters
			// fall, so a finding names one of them: what holds is that the needle is found in the span
			// it was planted in
			inSpan := false
			for _, finding := range found.Scan() {
				inSpan = inSpan || (finding.Needle == "field" && int64(offset) <= finding.Offset && finding.Offset < int64(offset+len(leaked)))
			}
			if !inSpan {
				t.Errorf("encoding %d (%s) at offset %d: not found in %q", index, encoding.form, offset, line)
			}
		}
	}
	// where a form is its own bytes alone, the finding names it
	for _, encoding := range encodings {
		if encoding.form != "hex" && encoding.form != "utf-16le" && encoding.form != "utf-16be" {
			continue
		}
		found := NewPrivacyCapture()
		found.needles = capture.needles
		found.Add(PrivacyClassLog, "log", encoding.encode(body, text))
		wantFound(t, found.Scan(), "field", encoding.form, encoding.form)
	}
	// a raw finding says where it was
	found := NewPrivacyCapture()
	found.needles = capture.needles
	found.Add(PrivacyClassRedis, "redis {x}y", append([]byte("0123456789"), text...))
	findings := found.Scan()
	if len(findings) != 1 || findings[0].Offset != 10 || findings[0].NeedleKind != "canary text" || findings[0].Class != PrivacyClassRedis {
		t.Errorf("%v", findings)
	}
}

// A stream read a byte at a time puts a chunk boundary inside the needle at every place it can fall.
func TestScanFindsANeedleAcrossAChunkBoundary(t *testing.T) {
	capture := NewPrivacyCapture()
	body := capture.Canary("contents")
	text := capture.CanaryText("path")
	haystack := append(append(append(privacyFiller(1, 100), body...), privacyFiller(2, 77)...), base64.StdEncoding.EncodeToString([]byte(text))...)
	haystack = append(haystack, privacyFiller(3, 3)...)
	for _, open := range []func() (io.ReadCloser, error){
		func() (io.ReadCloser, error) {
			return io.NopCloser(iotest.OneByteReader(bytes.NewReader(haystack))), nil
		},
		func() (io.ReadCloser, error) { return io.NopCloser(iotest.HalfReader(bytes.NewReader(haystack))), nil },
		func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(haystack)), nil },
	} {
		capture.items = nil
		capture.AddItem(&PrivacyItem{Class: PrivacyClassObject, Name: "object seg/a", Open: open})
		findings := capture.Scan()
		wantFound(t, findings, "contents", "raw", "stream")
		wantFound(t, findings, "path", "base64", "stream")
		for _, finding := range findings {
			if finding.Needle == "contents" && finding.Offset != 100 {
				t.Errorf("found at %d", finding.Offset)
			}
		}
	}
	// a stream past the view bound still scans whole, raw
	matcher := newPrivacyMatcher(capture.needles, nil, DefaultPrivacyCaptureSettings().SecretMinByteCount)
	matcher.decode.MaxViewByteCount = 64
	hits := 0
	head, err := matcher.scanStream(iotest.OneByteReader(bytes.NewReader(haystack)), 64, 64, nil, func(pattern *privacyPattern, offset int64) { hits += 1 })
	if err != nil || head != nil || hits != 2 {
		t.Errorf("head %d bytes, %d hits, %v", len(head), hits, err)
	}
}

// Compressed and escaped, and nested: every view a body opens is scanned, and opened again.
func TestScanOpensEveryCompressionAndEscape(t *testing.T) {
	capture := NewPrivacyCapture()
	text := capture.CanaryText("subject")
	gzipped := func(body []byte) []byte {
		var out bytes.Buffer
		writer := gzip.NewWriter(&out)
		writer.Write(body)
		writer.Close()
		return out.Bytes()
	}
	zlibbed := func(body []byte) []byte {
		var out bytes.Buffer
		writer := zlib.NewWriter(&out)
		writer.Write(body)
		writer.Close()
		return out.Bytes()
	}
	deflated := func(body []byte) []byte {
		var out bytes.Buffer
		writer, _ := flate.NewWriter(&out, flate.BestCompression)
		writer.Write(body)
		writer.Close()
		return out.Bytes()
	}
	brotlied := func(body []byte) []byte {
		var out bytes.Buffer
		writer := brotli.NewWriter(&out)
		writer.Write(body)
		writer.Close()
		return out.Bytes()
	}
	zstded := func(body []byte) []byte {
		encoder, err := zstd.NewWriter(nil)
		if err != nil {
			t.Fatal(err)
		}
		defer encoder.Close()
		return encoder.EncodeAll(body, nil)
	}
	quoted := func(body []byte) []byte {
		var out bytes.Buffer
		writer := quotedprintable.NewWriter(&out)
		writer.Binary = true
		writer.Write(body)
		writer.Close()
		return out.Bytes()
	}
	line := func(leak []byte) []byte {
		return append(append([]byte("From: someone@example.test\r\nSubject: "), leak...), []byte("\r\n\r\nbody text")...)
	}
	base64Text := []byte(base64.StdEncoding.EncodeToString([]byte(text)))
	// a soft break inside the value: a line long enough that the writer breaks within the canary
	softBroken := quoted(append(bytes.Repeat([]byte("q"), 60), []byte(text+" é")...))
	if !bytes.Contains(softBroken, []byte("=\r\n")) {
		t.Fatalf("no soft break in %q", softBroken)
	}
	for _, planted := range []struct {
		body []byte
		view string
		form string
	}{
		{body: gzipped(line(base64Text)), view: "gzip", form: "base64"},
		{body: zlibbed(line([]byte(text))), view: "zlib", form: "raw"},
		{body: deflated(line([]byte(text))), view: "deflate", form: "raw"},
		{body: brotlied(line([]byte(text))), view: "brotli", form: "raw"},
		{body: zstded(line([]byte(text))), view: "zstd", form: "raw"},
		{body: softBroken, view: "quoted-printable", form: "raw"},
		{body: []byte("q=" + url.QueryEscape(text+"/"+text)), view: "", form: "raw"},
		{body: gzipped(softBroken), view: "gzip > quoted-printable", form: "raw"},
		{body: zstded(gzipped(line(base64Text))), view: "zstd > gzip", form: "base64"},
	} {
		found := NewPrivacyCapture()
		found.needles = capture.needles
		found.Add(PrivacyClassLog, "log", planted.body)
		findings := found.Scan()
		ok := false
		for _, finding := range findings {
			ok = ok || (finding.View == planted.view && finding.Form == planted.form)
		}
		if !ok {
			t.Errorf("%s as %s: %v", planted.view, planted.form, findings)
		}
	}
}

// 256 MiB of random bytes, streamed, hold no canary, key or value: the forms are long enough that
// nothing turns up by chance.
func TestScanFindsNothingInRandomBytes(t *testing.T) {
	if testing.Short() {
		t.Skip("256 MiB")
	}
	capture := NewPrivacyCapture()
	capture.Canary("contents")
	capture.CanaryText("path")
	capture.CanaryText("query")
	capture.AddSecret("K_test", []byte("synthetic-key-bytes-of-a-test"))
	capture.Forbid("address", []byte("198.51.100.23"))
	random := rand.NewChaCha8([32]byte{0x5c})
	const byteCount = 256 * 1024 * 1024
	capture.AddItem(&PrivacyItem{Class: PrivacyClassObject, Name: "object seg/random", Open: func() (io.ReadCloser, error) {
		return io.NopCloser(io.LimitReader(random, byteCount)), nil
	}})
	if findings := capture.Scan(); len(findings) != 0 {
		t.Errorf("%v", findings)
	}
}

// The prefilter stays sparse however many patterns it holds, so most offsets cost no lookup, and passes each of them. One
// of a fixed size has nearly every bit set by the keys of a repo of 120,000 files, and a scan of a small world then takes
// minutes. The keys are seeded, so the count that passes is the same on every run.
func TestPrefilterStaysSparseOverManyPatterns(t *testing.T) {
	random := rand.New(rand.NewChaCha8([32]byte{0x7f}))
	for _, count := range []int{0, 1, 1000, 200_000} {
		keys := make([]uint64, count)
		prefilter := newPrivacyPrefilter()
		for index := range keys {
			keys[index] = random.Uint64()
			prefilter.add(keys[index], uint32(index), 3)
		}
		for index, key := range keys {
			if places := prefilter.places(key, privacyKeyHash(key)); !prefilter.mayHold(privacyKeyHash(key)) || len(places) != 1 || prefilter.needles[places[0]] != uint32(index) {
				t.Fatalf("a prefilter of %d patterns leaves one of them out", count)
			}
		}
		const probeCount = 100_000
		passed := 0
		for range probeCount {
			if prefilter.mayHold(privacyKeyHash(random.Uint64())) {
				passed++
			}
		}
		if probeCount/16 < passed {
			t.Errorf("a prefilter of %d patterns passes %d of %d offsets that hold none", count, passed, probeCount)
		}
	}
}

// A scan of many items at once says what a scan of one after another says, in the items' order. The items are seeded, so
// a wrong order comes back with the same names.
func TestScanOfManyItemsKeepsTheirOrder(t *testing.T) {
	source := rand.NewChaCha8([32]byte{0x31})
	random := rand.New(source)
	secret := make([]byte, 32)
	source.Read(secret)
	items, want := []*PrivacyItem{}, []string{}
	for index := range 500 {
		item := &PrivacyItem{Class: PrivacyClassObject, Name: fmt.Sprintf("object %03d", index), Body: make([]byte, random.IntN(4096))}
		source.Read(item.Body)
		if index%7 == 0 {
			item.Body = append(item.Body, secret...)
			want = append(want, item.Name)
		}
		items = append(items, item)
	}
	var alone []*PrivacyFinding
	for _, concurrency := range []int{1, 0, 8} {
		settings := DefaultPrivacyCaptureSettings()
		settings.ScanItemConcurrency = concurrency
		capture := NewPrivacyCaptureWithSettings(settings)
		capture.AddSecret("a key", secret)
		report := capture.ScanItems(items)
		if alone == nil {
			alone = report.Findings
		}
		if !slices.EqualFunc(report.Findings, alone, func(a, b *PrivacyFinding) bool { return *a == *b }) {
			t.Errorf("%d at once found %v, one after another %v", concurrency, report.Findings, alone)
		}
		// random bytes may open as an encoding that shows the key a second time
		found := []string{}
		for _, finding := range report.Findings {
			found = append(found, finding.Source)
		}
		found = slices.Compact(found)
		if !slices.Equal(found, want) || report.ClassItemCounts[PrivacyClassObject] != len(items) {
			t.Errorf("%d at once: found %q of %d items, want %q", concurrency, found, report.ClassItemCounts[PrivacyClassObject], want)
		}
	}
}

// A view is let go before the next is opened: together, those of a large body are many times its size.
func TestScanHoldsOneViewOfABody(t *testing.T) {
	var body bytes.Buffer
	for index := range 3 {
		writer := gzip.NewWriter(&body)
		writer.Write(bytes.Repeat([]byte{byte('a' + index)}, 1024*1024))
		writer.Close()
	}
	var before weak.Pointer[privacyView]
	count := 0
	openPrivacyViews(body.Bytes(), defaultPrivacyDecodeSettings(), func(view *privacyView) {
		runtime.GC()
		if 0 < count && before.Value() != nil {
			t.Errorf("view %d was still held as view %d was read", count-1, count)
		}
		before = weak.Make(view)
		count += 1
	})
	if count < 3 {
		t.Errorf("%d views of 3 members", count)
	}
}

// A decoder that stopped inside one body opens the next one whole, and holds nothing of it afterward: the headerless
// formats' decoders are kept between items.
func TestScanOpensABodyAfterOneThatFailed(t *testing.T) {
	text := bytes.Repeat([]byte("the words of a message, "), 4000)
	compressed := func(name string) []byte {
		body := &bytes.Buffer{}
		var writer io.WriteCloser
		if name == "brotli" {
			writer = brotli.NewWriter(body)
		} else {
			writer, _ = flate.NewWriter(body, flate.BestCompression)
		}
		writer.Write(text)
		writer.Close()
		return body.Bytes()
	}
	settings := defaultPrivacyDecodeSettings()
	for name, readers := range map[string]*sync.Pool{"deflate": &privacyDeflateReaders, "brotli": &privacyBrotliReaders} {
		whole := compressed(name)
		broken := slices.Clone(whole)
		for index := len(broken) / 2; index < len(broken); index += 1 {
			broken[index] ^= 0xff
		}
		for _, field := range [][]byte{whole, whole[:len(whole)/2], whole, broken, whole, nil, whole} {
			view, ok := readHeaderlessPrivacyView(readers, field, settings)
			if want := bytes.Equal(field, whole); ok != want || want && !bytes.Equal(view, text) {
				t.Errorf("%s: a field of %d bytes opened to %d bytes, %t", name, len(field), len(view), ok)
			}
		}
	}
}

// Random bytes that read as a brotli block of 16 MiB cost no buffer of that size, and every whole brotli stream still
// opens, one of blocks that are not compressed too. The bytes are seeded: whether random ones read as another format
// would else change from run to run.
func TestScanTriesNoBrotliBlockPastItsEnd(t *testing.T) {
	random := make([]byte, 300_000)
	rand.NewChaCha8([32]byte{41}).Read(random)
	// WBITS 24, not the last block, six nibbles of length less one, uncompressed
	header := binary.LittleEndian.AppendUint64(nil, 0b1111|0<<4|2<<5|0xffffff<<7|1<<31)
	field := append(header[:4:4], random[:1000]...)
	settings := defaultPrivacyDecodeSettings()
	before, after := runtime.MemStats{}, runtime.MemStats{}
	runtime.ReadMemStats(&before)
	for range 20 {
		openPrivacyViews(field, settings, func(view *privacyView) {
			if view.name == "brotli" {
				t.Errorf("a block past its end opened to %d bytes", len(view.body))
			}
		})
	}
	runtime.ReadMemStats(&after)
	if took := after.TotalAlloc - before.TotalAlloc; 8*1024*1024 < took {
		t.Errorf("%d bytes taken for a field of %d", took, len(field))
	}
	text := bytes.Repeat([]byte("the words of a message, "), 4000)
	for name, body := range map[string][]byte{"text": text, "random": random, "short": random[:40], "one byte": random[:1]} {
		for _, options := range []brotli.WriterOptions{{Quality: 0}, {Quality: 1, LGWin: 10}, {Quality: 5, LGWin: 16}, {Quality: 5, LGWin: 17}, {Quality: 9, LGWin: 24}, {Quality: 11}} {
			compressed := &bytes.Buffer{}
			writer := brotli.NewWriterOptions(compressed, options)
			writer.Write(body)
			writer.Close()
			whole := compressed.Bytes()
			if brotliBlockPastEnd(whole) {
				t.Errorf("%s at %+v is refused", name, options)
			}
			if view, ok := readHeaderlessPrivacyView(&privacyBrotliReaders, whole, settings); !ok || !bytes.Equal(view, body) {
				t.Errorf("%s at %+v opened to %d bytes, %t", name, options, len(view), ok)
			}
			for cut := range min(len(whole), 200) {
				if _, ok := readHeaderlessPrivacyView(&privacyBrotliReaders, whole[:cut], settings); ok && brotliBlockPastEnd(whole[:cut]) {
					t.Errorf("%s at %+v opens at %d bytes and is refused", name, options, cut)
				}
			}
		}
	}
}

// The items read at once stay in the budget, a larger one is read alone, and each is read.
func TestScanReadsItemsWithinItsBudget(t *testing.T) {
	settings := DefaultPrivacyCaptureSettings()
	settings.ScanItemConcurrency, settings.ScanItemsByteCount = 8, 100
	capture := NewPrivacyCaptureWithSettings(settings)
	secret := []byte("synthetic-key-bytes-of-a-test")
	capture.AddSecret("a key", secret)
	var stateLock sync.Mutex
	held, items := int64(0), []*PrivacyItem{}
	for index := range 64 {
		byteCount := []int64{30, 45, 60, 500}[index%4]
		items = append(items, &PrivacyItem{Class: PrivacyClassObject, Name: fmt.Sprintf("object %03d", index), openByteCount: byteCount, Open: func() (io.ReadCloser, error) {
			stateLock.Lock()
			defer stateLock.Unlock()
			if held += byteCount; settings.ScanItemsByteCount < held && held != byteCount {
				t.Errorf("%d bytes were read at once", held)
			}
			return &testBudgetReader{Reader: bytes.NewReader(secret), closed: func() {
				stateLock.Lock()
				defer stateLock.Unlock()
				held -= byteCount
			}}, nil
		}})
	}
	found := map[string]bool{}
	for _, finding := range capture.ScanItems(items).Findings {
		found[finding.Source] = true
	}
	if len(found) != len(items) || held != 0 {
		t.Errorf("found the key in %d of %d items, and %d bytes are still held", len(found), len(items), held)
	}
}

// Streams of unknown length are read together while they are short, and each counts as the most a scan keeps of one
// once it is longer.
func TestScanReadsShortStreamsTogether(t *testing.T) {
	settings := DefaultPrivacyCaptureSettings()
	settings.ScanItemConcurrency, settings.ScanProbeByteCount = 8, 1000
	settings.ScanItemsByteCount = 2 * int64(defaultPrivacyDecodeSettings().MaxViewByteCount)
	capture := NewPrivacyCaptureWithSettings(settings)
	secret := []byte("synthetic-key-bytes-of-a-test")
	capture.AddSecret("a key", secret)
	var stateLock sync.Mutex
	long, items := 0, []*PrivacyItem{}
	// a short one ends once eight are open, and a long one once it has been read past the probe
	open := make(chan struct{}, 8)
	var opened sync.WaitGroup
	opened.Add(8)
	for index := range 8 {
		items = append(items, &PrivacyItem{Class: PrivacyClassObject, Name: fmt.Sprintf("short %d", index), Open: func() (io.ReadCloser, error) {
			opened.Done()
			opened.Wait()
			open <- struct{}{}
			return io.NopCloser(bytes.NewReader(secret)), nil
		}})
	}
	for index := range 16 {
		items = append(items, &PrivacyItem{Class: PrivacyClassObject, Name: fmt.Sprintf("long %d", index), Open: func() (io.ReadCloser, error) {
			first, counted := true, false
			return &testBudgetReader{Reader: testReaderFunc(func(body []byte) (int, error) {
				if first {
					first = false
					return copy(body, bytes.Repeat([]byte("."), 2000)), nil
				}
				if counted {
					return 0, io.EOF
				}
				// past the probe, so it has waited for its place
				counted = true
				stateLock.Lock()
				defer stateLock.Unlock()
				if long++; 2 < long {
					t.Errorf("%d long streams were read at once", long)
				}
				return copy(body, secret), nil
			}), closed: func() {
				stateLock.Lock()
				defer stateLock.Unlock()
				long--
			}}, nil
		}})
	}
	done := make(chan []*PrivacyFinding, 1)
	go func() { done <- capture.ScanItems(items).Findings }()
	select {
	case findings := <-done:
		found := map[string]bool{}
		for _, finding := range findings {
			found[finding.Source] = true
		}
		if len(found) != len(items) || long != 0 {
			t.Errorf("found the key in %d of %d streams, and %d are still counted", len(found), len(items), long)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("only %d of 8 short streams were read at once", len(open))
	}
}

// A store's many short streams are read together, more at once than the scan reads of items whose size it knows, each of
// which takes a processor and what its views hold.
func TestScanReadsMoreStreamsAtOnceThanSizedItems(t *testing.T) {
	settings := DefaultPrivacyCaptureSettings()
	settings.ScanItemConcurrency, settings.ScanStreamConcurrency = 2, 16
	capture := NewPrivacyCaptureWithSettings(settings)
	secret := []byte("synthetic-key-bytes-of-a-test")
	capture.AddSecret("a key", secret)
	var stateLock sync.Mutex
	sizedCount, items := 0, []*PrivacyItem{}
	for index := range 32 {
		items = append(items, &PrivacyItem{Class: PrivacyClassStore, Name: fmt.Sprintf("file %02d", index), openByteCount: int64(len(secret)), Open: func() (io.ReadCloser, error) {
			stateLock.Lock()
			defer stateLock.Unlock()
			if sizedCount++; settings.ScanItemConcurrency < sizedCount {
				t.Errorf("%d items of a known size were read at once", sizedCount)
			}
			return &testBudgetReader{Reader: bytes.NewReader(secret), closed: func() {
				stateLock.Lock()
				defer stateLock.Unlock()
				sizedCount--
			}}, nil
		}})
	}
	// each stream answers once as many are open as the scan may read at once
	open := make(chan struct{}, settings.ScanStreamConcurrency)
	var opened sync.WaitGroup
	opened.Add(settings.ScanStreamConcurrency)
	for index := range settings.ScanStreamConcurrency {
		items = append(items, &PrivacyItem{Class: PrivacyClassObject, Name: fmt.Sprintf("object %02d", index), Open: func() (io.ReadCloser, error) {
			open <- struct{}{}
			opened.Done()
			opened.Wait()
			return io.NopCloser(bytes.NewReader(secret)), nil
		}})
	}
	done := make(chan []*PrivacyFinding, 1)
	go func() { done <- capture.ScanItems(items).Findings }()
	select {
	case findings := <-done:
		sources := []string{}
		for _, finding := range findings {
			if len(sources) == 0 || sources[len(sources)-1] != finding.Source {
				sources = append(sources, finding.Source)
			}
		}
		wants := []string{}
		for _, item := range items {
			wants = append(wants, item.Name)
		}
		if !slices.Equal(sources, wants) {
			t.Errorf("found the key in %v, want it in each item, in their order", sources)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("only %d of %d short streams were read at once", len(open), settings.ScanStreamConcurrency)
	}
}

// What is escaped is decoded and what only looks it stays, and a body that escapes nothing opens no view.
func TestScanDecodesEscapesAlone(t *testing.T) {
	for body, want := range map[string]string{
		"":              "",
		"a=b==":         "",
		"=4":            "",
		"=41=zz=42":     "A=zzB",
		"a=\r\nb=\nc=":  "abc=",
		"==41":          "=A",
		"=E2=80=94 end": "\u2014 end",
	} {
		if decoded, _, ok := decodeQuotedPrintable([]byte(body)); string(decoded) != want || ok != (want != "") {
			t.Errorf("%q decodes as %q, %v", body, decoded, ok)
		}
	}
	for body, want := range map[string]string{
		"100% sure%":  "",
		"%4":          "",
		"a%2Fb%2fc%z": "a/b/c%z",
		"%25%32%35":   "%25",
	} {
		if decoded, _, ok := decodePercent([]byte(body)); string(decoded) != want || ok != (want != "") {
			t.Errorf("%q decodes as %q, %v", body, decoded, ok)
		}
	}
}

// A value that an escape cuts is found wherever the escape stands in it, in a body whose escapes are far apart too, where
// only what is around each is read again.
func TestScanReadsAroundSparseEscapes(t *testing.T) {
	capture := NewPrivacyCapture()
	text := capture.CanaryText("subject")
	filler := strings.Repeat("a line of a message without anything in it\n", 100)
	bodies, want := []string{}, []string{}
	for at := 1; at < len(text); at += 10 {
		escaped := func(mark string) string { return fmt.Sprintf("%s%s%02X%s", text[:at], mark, text[at], text[at+1:]) }
		bodies = append(bodies, filler+text[:at]+"=\r\n"+text[at:]+filler, filler+escaped("=")+filler, filler+escaped("%")+filler,
			// two apart, and one within the other
			filler+filler+escaped("%")+filler+filler+filler+escaped("=")+filler, filler+strings.ReplaceAll(escaped("%"), "%", "=25")+filler)
		want = append(want, "quoted-printable", "quoted-printable", "percent", "percent quoted-printable", "quoted-printable > percent")
	}
	for index, body := range bodies {
		found := map[string]bool{}
		for _, finding := range capture.ScanItems([]*PrivacyItem{{Class: PrivacyClassHandler, Name: "a body", Body: []byte(body)}}).Findings {
			if finding.NeedleKind == privacyNeedleCanaryText {
				found[finding.View] = true
			}
		}
		for _, view := range []string{"quoted-printable", "percent", "quoted-printable > percent"} {
			alone := want[index] == view || want[index] == "percent quoted-printable" && view != "quoted-printable > percent"
			if alone && !found[view] {
				t.Errorf("body %d: the text is not found in %q, but in %v", index, view, found)
			}
		}
	}
}

// Where a body holds not even the first bytes of what is looked for, the view its escapes open is read where such bytes
// could start over an escape, not over the length of the longest key before each: with a key of thousands of bytes, a
// server's log was read whole again for each of its views. A key that starts in a body and goes on over an escape is
// found all the same, in one whose chunks an earlier scan read too. The bytes are seeded.
func TestScanReadsOnlyTheEscapesOfABareBody(t *testing.T) {
	source := rand.NewChaCha8([32]byte{0x18})
	key, random := make([]byte, 4096), make([]byte, 768*1024)
	source.Read(key)
	source.Read(random)
	// no mark of an escape and no stream's first bytes stand in it
	text := base64.RawStdEncoding.EncodeToString(random)
	const pieceByteCount = 4096
	var bare strings.Builder
	escapeCount := 0
	for at := 0; at < len(text); at += 2 * pieceByteCount {
		bare.WriteString(text[at:at+pieceByteCount] + "=41" + text[at+pieceByteCount:at+2*pieceByteCount] + "%41")
		escapeCount++
	}
	whole, chunked := NewPrivacyCapture(), NewPrivacyCapture()
	chunked.HoldChunks()
	for _, capture := range []*PrivacyCapture{whole, chunked} {
		capture.AddSecret("a long key", key)
		scan := func(body string) []*PrivacyFinding {
			return capture.ScanItems([]*PrivacyItem{capture.handlerItem("evs response body", []byte(body))}).Findings
		}
		if findings := scan(bare.String()); len(findings) != 0 {
			t.Errorf("%d findings in a body without the key", len(findings))
		}
		// quoted-printable, percent, and each within the other
		limit := int64(4 * escapeCount * privacyValueMinByteCount)
		if read := capture.matcher.viewReadByteCount.Load(); read == 0 || limit < read {
			t.Errorf("%d bytes read of the views of a body with %d escapes of each kind, want at most %d", read, escapeCount, limit)
		}
		keyText := hex.EncodeToString(key)
		before, after := text[:8*pieceByteCount], text[8*pieceByteCount:16*pieceByteCount]
		// within a pattern's first bytes, and far past them
		for _, at := range []int{3, 5000} {
			body := before + keyText[:at] + "=\r\n" + keyText[at:] + after
			for _, body := range []string{body, body + "and what a later answer adds"} {
				findings := scan(body)
				if len(findings) != 1 || findings[0].View != "quoted-printable" || findings[0].Form != "hex" || findings[0].Offset != int64(len(before)) {
					t.Errorf("a key cut after %d bytes: %d findings in a body of %d bytes, want it once, in its quoted-printable view", at, len(findings), len(body))
				}
			}
		}
	}
	if chunked.matcher.repeatedByteCount.Load() == 0 {
		t.Error("the scan read every chunk again, so no body was judged by what an earlier scan read of it")
	}
}

type testReaderFunc func(body []byte) (int, error)

func (self testReaderFunc) Read(body []byte) (int, error) { return self(body) }

// Keys given since the last scan are added to what it looked for, and a key costs the scan under a thousand bytes, not
// the text of each of its forms. The keys are seeded, so what they cost is the same on every run.
func TestScanLooksForKeysAddedSince(t *testing.T) {
	source := rand.NewChaCha8([32]byte{0x44})
	key := func() []byte {
		body := make([]byte, 32)
		source.Read(body)
		return body
	}
	capture := NewPrivacyCapture()
	const keyCount = 20_000
	for range keyCount {
		capture.AddSecret("a key", key())
	}
	heap := func() int64 {
		runtime.GC()
		stats := &runtime.MemStats{}
		runtime.ReadMemStats(stats)
		return int64(stats.HeapAlloc)
	}
	before := heap()
	first := capture.needles[keyCount/2].body
	found := func(body []byte, forms ...string) {
		t.Helper()
		findings := []string{}
		for _, finding := range capture.ScanItems([]*PrivacyItem{{Class: PrivacyClassObject, Name: "object", Body: body}}).Findings {
			findings = append(findings, finding.Form)
		}
		if !slices.Equal(findings, forms) {
			t.Fatalf("found %v, want %v", findings, forms)
		}
	}
	found(slices.Concat([]byte("..."), first, []byte("...")), "raw")
	if held := (heap() - before) / keyCount; 1000 < held {
		t.Errorf("a key of 32 bytes takes %d more", held)
	}
	matcher := capture.matcher
	second := key()
	capture.AddSecret("a later key", second)
	found([]byte(hex.EncodeToString(second)+" "+base64.StdEncoding.EncodeToString(first)), "hex", "base64")
	if capture.matcher != matcher {
		t.Error("one more key had every form of the others made again")
	}
	// a scan under way keeps the keys it began with
	third := key()
	capture.ScanItems([]*PrivacyItem{{Class: PrivacyClassObject, Name: "object", Open: func() (io.ReadCloser, error) {
		capture.AddSecret("a key added meanwhile", third)
		found(third, "raw")
		return io.NopCloser(bytes.NewReader(nil)), nil
	}}})
	if capture.matcher == matcher || matcher.scanCount != 0 || capture.matcher.scanCount != 0 || len(matcher.needles) != keyCount+1 || len(capture.matcher.needles) != keyCount+2 {
		t.Errorf("a scan read %d keys while %d were looked for", len(matcher.needles), len(capture.matcher.needles))
	}
}

type testBudgetReader struct {
	io.Reader
	closed func()
}

func (self *testBudgetReader) Close() error {
	self.closed()
	return nil
}

// A declared value passes only in the class of the row that declares it, and only while §2.8's list
// holds that row live.
func TestDeclaredValuesPassOnlyWithTheirRow(t *testing.T) {
	capture := NewPrivacyCapture()
	serverName := capture.CanaryText("sni")
	capture.Add(PrivacyClassHandler, "tlsedge hello", []byte(serverName))
	capture.Add(PrivacyClassLog, "log", []byte(serverName))
	if err := capture.Declare("tls-1", "sni", PrivacyClassHandler); err != nil {
		t.Fatal(err)
	}
	findings := capture.Scan()
	if len(findings) != 1 || findings[0].Class != PrivacyClassLog {
		t.Errorf("%v", findings)
	}
	for _, planted := range []struct {
		rowId string
		class PrivacyClass
		want  string
	}{
		{rowId: "tls-999", class: PrivacyClassLog, want: "no such row"},
		{rowId: "api-12", class: PrivacyClassLog, want: "withdrawn"},
		{rowId: "tls-1", class: "CC9/elsewhere", want: "no capture class"},
	} {
		if err := capture.Declare(planted.rowId, "sni", planted.class); err == nil || !strings.Contains(err.Error(), planted.want) {
			t.Errorf("%s: %v", planted.rowId, err)
		}
	}
	// the failed declarations declared nothing
	if findings := capture.Scan(); len(findings) != 1 {
		t.Errorf("%v", findings)
	}
}

// A declaration that names an item passes that item's hits alone: another item of its class, another form and another
// class stay findings, and one that names nothing is refused.
func TestDeclaredItemsPassAlone(t *testing.T) {
	capture := NewPrivacyCapture()
	key := bytes.Repeat([]byte("k1"), 16)
	capture.AddSecret("K_mxc_day", key)
	capture.Add(PrivacyClassRedis, "redis {vhk}mx:20260102", key)
	if err := capture.DeclareWhere("mx-1", "K_mxc_day", PrivacyClassRedis, nil); err == nil {
		t.Fatal("a declaration that names nothing was taken")
	}
	if findings := capture.Scan(); len(findings) != 1 {
		t.Fatalf("undeclared, the scan found %v", findings)
	}
	if err := capture.DeclareWhere("mx-1", "K_mxc_day", PrivacyClassRedis, func(finding *PrivacyFinding) bool {
		return finding.Source == "redis {vhk}mx:20260102" && finding.Form == "raw"
	}); err != nil {
		t.Fatal(err)
	}
	if findings := capture.Scan(); len(findings) != 0 {
		t.Fatalf("declared, the scan found %v", findings)
	}
	capture.Add(PrivacyClassRedis, "redis {vhk}mx:20260103", key)
	capture.Add(PrivacyClassRedis, "redis {vhk}mx:20260102", []byte(hex.EncodeToString(key)))
	capture.Add(PrivacyClassLog, "redis {vhk}mx:20260102", key)
	found := []string{}
	for _, finding := range capture.Scan() {
		found = append(found, fmt.Sprintf("%s %s %s", finding.Class, finding.Source, finding.Form))
	}
	want := []string{"CC3/redis redis {vhk}mx:20260103 raw", "CC3/redis redis {vhk}mx:20260102 hex", "CC4/log redis {vhk}mx:20260102 raw"}
	if !slices.Equal(found, want) {
		t.Errorf("the scan found %v, want %v", found, want)
	}
}

// A secret too short to look for is a finding, never dropped, and so is a forbidden value too short.
func TestAShortSecretIsRefusedLoudly(t *testing.T) {
	capture := NewPrivacyCapture()
	capture.AddSecret("nonce", []byte("fifteen bytes!!"))
	capture.Forbid("port", []byte("5671"))
	capture.AddSecret("K_ok", []byte("sixteen bytes!!!"))
	findings := capture.Scan()
	if len(findings) != 2 {
		t.Fatalf("%v", findings)
	}
	for index, want := range []string{"nonce", "port"} {
		if findings[index].NeedleKind != "refused" || findings[index].Needle != want || !strings.Contains(findings[index].String(), "under") {
			t.Errorf("%v", findings[index])
		}
	}
}

// A forbidden value under 16 bytes is looked for raw, upper or lower case, and not encoded.
func TestAShortForbiddenValueIsLookedForRaw(t *testing.T) {
	capture := NewPrivacyCapture()
	capture.Forbid("address", []byte("2001:DB8:1"))
	capture.Add(PrivacyClassLog, "log", []byte("dial 2001:db8:1::25 refused"))
	capture.Add(PrivacyClassLog, "log", []byte(base64.StdEncoding.EncodeToString([]byte("2001:db8:1"))))
	findings := capture.Scan()
	if len(findings) != 1 || findings[0].Form != "raw" || findings[0].Offset != 5 {
		t.Errorf("%v", findings)
	}
}

// mx-4's listener input is §2.8's one exception: its class is never read, and the same bytes anywhere
// else are a finding.
func TestMx4InputIsNeverScanned(t *testing.T) {
	capture := NewPrivacyCapture()
	body := capture.CanaryText("report body")
	capture.Add(PrivacyClassMx4Input, "rpt listener", []byte(body))
	if findings := capture.Scan(); len(findings) != 0 {
		t.Errorf("%v", findings)
	}
	capture.Add(PrivacyClassHandler, "mxedge", []byte(body))
	if findings := capture.Scan(); len(findings) != 1 || findings[0].Class != PrivacyClassHandler {
		t.Errorf("%v", findings)
	}
}

func TestScanFindsAHookedKey(t *testing.T) {
	capture := NewPrivacyCapture()
	key := []byte("synthetic-key-bytes-for-this-test")
	capture.AddSecret("K_test", key)
	capture.Add("CC4", "log", []byte(base64.StdEncoding.EncodeToString(key)))
	findings := capture.Scan()
	if len(findings) == 0 || findings[0].Needle != "K_test" || findings[0].NeedleKind != "secret" {
		t.Errorf("findings %v", findings)
	}
}

func TestScanFindsNothingWhereNothingLeaked(t *testing.T) {
	capture := NewPrivacyCapture()
	capture.Canary("field")
	capture.CanaryText("name")
	capture.Add(PrivacyClassLog, "log", []byte("an ordinary log line"))
	if findings := capture.Scan(); len(findings) != 0 {
		t.Errorf("findings %v", findings)
	}
}

func TestAFindingNamesWhereItWas(t *testing.T) {
	capture := NewPrivacyCapture()
	text := capture.CanaryText("commit message")
	capture.Add(PrivacyClassRedis, "redis {x}y", []byte(text))
	findings := capture.Scan()
	if len(findings) == 0 {
		t.Fatal("no finding")
	}
	line := findings[0].String()
	for _, want := range []string{"commit message", "CC3/redis", "redis {x}y", "at 0", "as raw"} {
		if !strings.Contains(line, want) {
			t.Errorf("%q lacks %q", line, want)
		}
	}
}

// Every class the fakes hold is in the scan, so a leak through a store fails the run.
func TestScanReadsEveryFakeStore(t *testing.T) {
	net := newTestNet(t)
	ctx := t.Context()
	leaks := []func(canary string){
		func(canary string) { net.Fakes().Redis.Set(ctx, "{a}"+canary, []byte("value"), 0) },
		func(canary string) { net.Fakes().Redis.Set(ctx, "{a}k", []byte(canary), 0) },
		func(canary string) { net.Fakes().Redis.HashSet(ctx, "{a}h", map[string][]byte{"f": []byte(canary)}) },
		func(canary string) {
			net.Fakes().Redis.StreamAdd(ctx, "{a}s", 0, map[string][]byte{"f": []byte(canary)})
		},
		func(canary string) {
			cluster, _ := net.Fakes().Blobs.FirstCluster()
			cluster.PutIfNoneMatch(ctx, "head/a/_", []byte(canary), nil)
		},
		func(canary string) {
			cluster, _ := net.Fakes().Blobs.SegmentCluster()
			cluster.PutIfNoneMatch(ctx, "seg/"+canary+"/_", []byte("sealed"), nil)
		},
		func(canary string) {
			cluster, _ := net.Fakes().Blobs.FirstCluster()
			cluster.PutIfNoneMatch(ctx, "idx/a.e", []byte("x"), &sidecar.BlobPutOptions{Metadata: map[string]string{"state": canary}})
		},
		func(canary string) {
			net.Fakes().Metrics.Counter("urnetwork_evs_total", "help", "code").Add(1, canary)
		},
		func(canary string) {
			net.Fakes().Push.Hint(ctx, []connect.Id{connect.NewId()}, &sidecar.ClientHint{Topic: "core", Body: []byte(canary)})
		},
		func(canary string) {
			net.Fakes().Quota.ReportUsage(ctx, &sidecar.UsageBatch{
				BatchId:  connect.NewId(),
				Producer: "evs",
				Events:   []*sidecar.UsageEvent{{NetworkId: connect.NewId(), Meter: canary}},
			})
		},
		func(canary string) {
			net.Fakes().Tasks.Schedule(ctx, &sidecar.TaskRequest{Name: "job", OnceKey: "once", Args: []byte(canary)})
		},
		func(canary string) {
			net.Fakes().Tasks.Schedule(ctx, &sidecar.TaskRequest{Name: "job", OnceKey: canary})
		},
	}
	for index, leak := range leaks {
		// a kind of its own, since an earlier leak stays in the store
		kind := fmt.Sprintf("leak-%d", index)
		leak(net.Capture().CanaryText(kind))
		found := false
		for _, finding := range net.Capture().Scan() {
			found = found || finding.Needle == kind
		}
		if !found {
			t.Errorf("leak %d: not found", index)
		}
	}
}

func benchmarkPrivacyScan(b *testing.B, byteCount int) {
	capture := NewPrivacyCapture()
	for index := range 8 {
		capture.CanaryText(fmt.Sprintf("field %d", index))
	}
	capture.AddSecret("K_test", []byte("synthetic-key-bytes-of-a-bench"))
	matcher := newPrivacyMatcher(capture.needles, nil, DefaultPrivacyCaptureSettings().SecretMinByteCount)
	random := rand.New(rand.NewChaCha8([32]byte{0xbe}))
	body := make([]byte, byteCount)
	for index := range body {
		body[index] = byte(random.Uint32())
	}
	b.SetBytes(int64(byteCount))
	b.ResetTimer()
	for range b.N {
		matcher.scanRange(body, 0, len(body), func(pattern *privacyPattern, offset int) {
			b.Fatal("a hit in random bytes")
		})
	}
}

// The scan's cost per byte, which the three sizes hold equal: linear in bytes with the patterns fixed.
func BenchmarkPrivacyScan1MiB(b *testing.B) {
	benchmarkPrivacyScan(b, 1024*1024)
}

func BenchmarkPrivacyScan16MiB(b *testing.B) {
	benchmarkPrivacyScan(b, 16*1024*1024)
}

func BenchmarkPrivacyScan64MiB(b *testing.B) {
	benchmarkPrivacyScan(b, 64*1024*1024)
}

// A stream is opened where it starts: gzip, zstd and zlib's usual headers anywhere in a body, a zlib,
// deflate or brotli stream at the body's start or after a NUL, the fakes' field separator. A deflate or
// brotli stream inside text is not opened, which the self-test's Embeds names.
func TestScanOpensAStreamWhereItStarts(t *testing.T) {
	capture := NewPrivacyCapture()
	text := capture.CanaryText("value")
	// compressible, so no stored copy of the text is found by luck
	payload := []byte(strings.Repeat(text, 3))
	compressed := func(write func(out *bytes.Buffer)) []byte {
		var out bytes.Buffer
		write(&out)
		return out.Bytes()
	}
	gzipped := compressed(func(out *bytes.Buffer) {
		writer := gzip.NewWriter(out)
		writer.Write(payload)
		writer.Close()
	})
	zlibbed := compressed(func(out *bytes.Buffer) {
		writer := zlib.NewWriter(out)
		writer.Write(payload)
		writer.Close()
	})
	deflated := compressed(func(out *bytes.Buffer) {
		writer, _ := flate.NewWriter(out, flate.BestCompression)
		writer.Write(payload)
		writer.Close()
	})
	brotlied := compressed(func(out *bytes.Buffer) {
		writer := brotli.NewWriter(out)
		writer.Write(payload)
		writer.Close()
	})
	encoder, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	zstded := encoder.EncodeAll(payload, nil)
	encoder.Close()
	if bytes.Contains(gzipped, []byte(text)) || bytes.Contains(deflated, []byte(text[:16])) {
		t.Fatal("the stream holds the text as it is")
	}
	inText := func(stream []byte) []byte {
		return append(append([]byte("level=info msg=push body="), stream...), []byte(" done")...)
	}
	afterNul := func(stream []byte) []byte {
		return append([]byte("{evs}key\x00"), stream...)
	}
	for _, planted := range []struct {
		name  string
		body  []byte
		view  string
		found bool
	}{
		{name: "gzip in text", body: inText(gzipped), view: "gzip", found: true},
		{name: "zstd in text", body: inText(zstded), view: "zstd", found: true},
		{name: "zlib in text", body: inText(zlibbed), view: "zlib", found: true},
		{name: "deflate after a NUL", body: afterNul(deflated), view: "deflate", found: true},
		{name: "brotli after a NUL", body: afterNul(brotlied), view: "brotli", found: true},
		{name: "deflate in text", body: inText(deflated), found: false},
		{name: "brotli in text", body: inText(brotlied), found: false},
	} {
		found := NewPrivacyCapture()
		found.needles = capture.needles
		found.Add(PrivacyClassLog, "log", planted.body)
		findings := found.Scan()
		opened := false
		for _, finding := range findings {
			opened = opened || finding.View == planted.view
		}
		if planted.found && !opened {
			t.Errorf("%s: %v", planted.name, findings)
		}
		if !planted.found && len(findings) != 0 {
			t.Errorf("%s was opened, so the self-test's Embeds is out of date: %v", planted.name, findings)
		}
	}
}
