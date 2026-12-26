package sidecartest

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// One place a pattern stands at, as a finding names it.
type testPrivacyPlace struct {
	needle, view string
	offset       int64
}

// The scan as it would be with nothing left out: body and every view it opens, each read whole. seen is every place a
// pattern stands at; needed is those that stand in no body the view was opened from: in a view that is its body but for
// its escapes, only what runs over an escape.
func testScanWhole(matcher *privacyMatcher, view *privacyView, depth int, names []string, needed map[testPrivacyPlace]bool, seen map[testPrivacyPlace]bool) {
	matcher.scanRange(view.body, 0, len(view.body), func(pattern *privacyPattern, offset int) {
		place := testPrivacyPlace{needle: pattern.needle.label, view: strings.Join(names, " > "), offset: int64(offset)}
		seen[place] = true
		if view.changes == nil || slices.ContainsFunc(view.changes, func(at int) bool { return offset <= at && at < offset+len(pattern.body) }) {
			needed[place] = true
		}
	})
	if depth == matcher.decode.MaxDepth {
		return
	}
	openPrivacyViews(view.body, matcher.decode, func(opened *privacyView) {
		testScanWhole(matcher, opened, depth+1, append(slices.Clone(names), opened.name), needed, seen)
	})
}

// The scan reads of a view with few escapes only what is around them, and of a body whose chunks it read before only the
// rest (scanView, scanChunked). It finds what a scan that leaves nothing out finds: keys and their first bytes alone,
// long and short, in several forms, cut by soft breaks and escapes and by one kind of escape within the other, at a
// body's ends and in bodies of text and of random bytes. The bodies are seeded.
func TestScanFindsWhatAWholeReadFinds(t *testing.T) {
	seed := rand.NewChaCha8([32]byte{0x19})
	random := rand.New(seed)
	short, long := make([]byte, 32), make([]byte, 1500)
	seed.Read(short)
	seed.Read(long)
	whole, chunked := NewPrivacyCapture(), NewPrivacyCapture()
	chunked.settings.ChunkByteCount = 512
	chunked.HoldChunks()
	for _, capture := range []*PrivacyCapture{whole, chunked} {
		capture.AddSecret("a short key", short)
		capture.AddSecret("a long key", long)
	}
	needles := []*privacyNeedle{{label: "a short key", body: short}, {label: "a long key", body: long}}
	forms := []*privacyPattern{}
	for _, needle := range needles {
		forms = append(forms, needlePatterns(needle, whole.settings.SecretMinByteCount)...)
	}
	reference := newPrivacyMatcher(needles, nil, whole.settings.SecretMinByteCount)
	filler := func(byteCount int) []byte {
		body := make([]byte, byteCount)
		seed.Read(body)
		if random.IntN(4) == 0 {
			return body
		}
		return []byte(base64.RawStdEncoding.EncodeToString(body))[:byteCount]
	}
	// the marks of the escapes in what they escape are left as they are: a form that holds one is no text of these
	cut := func(text []byte) []byte {
		at := random.IntN(len(text))
		if random.IntN(2) == 0 {
			at = random.IntN(min(len(text), 2*privacyValueMinByteCount))
		}
		escaped := fmt.Sprintf("%02X", text[at])
		cuts := []string{"=\r\n" + string(text[at]), "=\n" + string(text[at]), "=" + escaped, "%" + escaped, "%3D" + escaped, "=25" + escaped, "%3D%0D%0A" + string(text[at]),
			"%253D" + escaped, "=\r" + string(text[at])}
		return slices.Concat(text[:at], []byte(cuts[random.IntN(len(cuts))]), text[at+1:])
	}
	kinds := map[string]int{}
	earlier := [][]byte{}
	for number := range 1500 {
		body := filler(1 + random.IntN(3000))
		for range random.IntN(4) {
			text := bytes.Clone(forms[random.IntN(len(forms))].body)
			if random.IntN(3) == 0 {
				// the first bytes alone, after which nothing is bare
				text = text[:privacyValueMinByteCount+random.IntN(4)]
			}
			for range random.IntN(3) {
				text = cut(text)
			}
			body = append(append(body, text...), filler(random.IntN(5000))...)
		}
		if 0 < len(earlier) && random.IntN(2) == 0 {
			// as a server's next answer goes on after the last one's bytes
			body = append(bytes.Clone(earlier[random.IntN(len(earlier))]), body...)
		}
		if len(body) < 20000 {
			earlier = append(earlier, body)
		}
		needed, seen := map[testPrivacyPlace]bool{}, map[testPrivacyPlace]bool{}
		testScanWhole(reference, &privacyView{body: body}, 0, nil, needed, seen)
		for name, capture := range map[string]*PrivacyCapture{"held whole": whole, "held by its chunks": chunked} {
			found := map[testPrivacyPlace]bool{}
			for _, finding := range capture.ScanItems([]*PrivacyItem{capture.handlerItem("a response body", body)}).Findings {
				place := testPrivacyPlace{needle: finding.Needle, view: finding.View, offset: finding.Offset}
				found[place] = true
				if !seen[place] {
					t.Fatalf("body %d of %d bytes, %s: the scan finds %+v, which a whole read does not", number, len(body), name, place)
				}
			}
			for place := range needed {
				if !found[place] {
					t.Fatalf("body %d of %d bytes, %s: the scan misses %+v", number, len(body), name, place)
				}
				kinds[place.view]++
			}
		}
	}
	for _, view := range []string{"", "quoted-printable", "percent", "quoted-printable > percent", "percent > quoted-printable"} {
		if kinds[view] == 0 {
			t.Errorf("no key was found in the view %q, so the bodies test nothing there: %v", view, kinds)
		}
	}
	if chunked.matcher.repeatedByteCount.Load() == 0 {
		t.Error("the scan read every chunk again, so no body was judged by what an earlier scan read of it")
	}
}
