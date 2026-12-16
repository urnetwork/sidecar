//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"errors"
	"io"
	"strings"
	"testing"
)

// Holds the exact synthetic bytes, available without opening any archive path.
//
//go:embed testdata/program/agentx/*.agentx
var testAgentxCorpusFiles embed.FS

// Pins the compressed bytes of every checked fixture.
var testAgentxCorpusDigests = map[string]string{
	"expanded-padding.agentx":       "d2d6ee76fc3e625fc25cc6e38117020ccfaf3385a4758f58d46dd374df3d51f6",
	"reject-absolute-path.agentx":   "a8e46224a2f575ba40218dba11a7c08cbc78296b917bac70c7fbcd26a3107000",
	"reject-agent-name.agentx":      "f4dc3cdbccaa0f50b40c760c48e15d01599cd1d43760ac3558c99c3f898e7c9c",
	"reject-device.agentx":          "5acf7aaf303a445173d779500f1b658f612fedf29c16267a928a83203359d831",
	"reject-dot-dot.agentx":         "4b427d2d07e47afd2a64c3d1a120b4a15e93678282f4f9df71d459f9e5cedbf5",
	"reject-duplicate-name.agentx":  "d94ab680cf5a686288430032a96f9b62cb605287bf49adb4f0662aef295c4cb9",
	"reject-fifo.agentx":            "a6f01b828a919f3a94ff21a24abdbcd7afe7384149d96ee9b4fb9d7999253c2b",
	"reject-hardlink.agentx":        "84e6618d3bded06d1c77dd686fa1eaadbd8f75fbd6436813096a66e8584ef3fe",
	"reject-inventory-hash.agentx":  "908ef55cc9d072207d53b05406e1ba8d6d08d5f11949a144d1bc4ad4f5aad73a",
	"reject-late-checksum.agentx":   "ad1c9d463564a34026cbc9dfaed8b3d8ecb9597844252072701e6dec70ba472d",
	"reject-nfc-alias.agentx":       "5631a69e2eb9cb13891e26cb9b362b55451f9f8838cab7dc9b1ffc5f872a4252",
	"reject-non-nfc-name.agentx":    "d6a726a66674dd8b7e7d301b0ae8c4628f7b75e62be822eb193f25df4d05b618",
	"reject-overlong-name.agentx":   "921b9f5d3c60d7debb49639d4857162d1ee9866811567f35f5ccb7745a42e4ae",
	"reject-signature.agentx":       "961c2bb2635f71655ed363db88e1a613968ac8f3d1af1797868d63fceff8d2d0",
	"reject-sparse-pax.agentx":      "a88946f1b8df7dc146051c858f53459740f9fb949831be8cc985dd1333f6da22",
	"reject-symlink.agentx":         "53da94e0109f800c2c5bd342478b1178374e07dacb211d572ae86c199bb08d12",
	"reject-unknown-format.agentx":  "8d03fd93befdcbf4a86ea439e0c0a386edfd7845db4bbd6342f75e787caf751f",
	"reject-unlisted-member.agentx": "976f29cdba9dd5f84cd81ab6f5fecf2ee357c2aa18af0b71ca72116275e14c41",
	"valid-definition-pax.agentx":   "f2f7d3283cee3853e4b76f8298cfa2770b3d3c3e268fc25a471262149847015e",
	"valid-prepared-ustar.agentx":   "68c5ee86b935c354857ed9e294187b9661287fb9831a7490481255ebd7b08a5a",
}

// Reads a bounded fixture from the test binary and checks its compressed digest.
func testAgentxCorpusFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := testAgentxCorpusFiles.ReadFile("testdata/program/agentx/" + name)
	want, valid := agentxSha256(testAgentxCorpusDigests[name])
	if err != nil || !valid || len(data) > 4*1024 || sha256.Sum256(data) != want {
		t.Fatalf("%s does not match the checked fixture: %v", name, err)
	}
	return data
}

// Gives tests a bounded view of the expanded bytes for separate framing checks.
func testAgentxCorpusExpanded(t *testing.T, data []byte) []byte {
	t.Helper()
	const maxExpanded = 64 * 1024
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(io.LimitReader(reader, maxExpanded+1))
	closeErr := reader.Close()
	if err != nil || closeErr != nil || len(raw) > maxExpanded {
		t.Fatalf("corpus fixture outside its expanded bound: %v, %v", err, closeErr)
	}
	return raw
}

// Inspects logical tar headers without extracting a member.
func testAgentxCorpusHeaders(t *testing.T, raw []byte) []*tar.Header {
	t.Helper()
	reader := tar.NewReader(bytes.NewReader(raw))
	var headers []*tar.Header
	for {
		header, err := reader.Next()
		if err == io.EOF {
			return headers
		}
		if err != nil {
			t.Fatal(err)
		}
		headers = append(headers, header)
	}
}

// Checks independent PAX and USTAR archives against the unchanged reader.
func TestAgentxCorpusReadsValidPair(t *testing.T) {
	definitionDigests := map[string]string{
		"agents/alpha.json": "33a5265d72363b091037c42282da74332240bdd364e6be323aff647401de3c92",
		"agents/alpha.md":   "aea4d5885f4887d02da160b2f7328593a7cfa33d8a979a3adf187c1ef70910b2",
		"agents/beta.json":  "34a351fe6dd7dcd487d84e131f6b86f10be4c296fdca590cf6f65cbb0ac8b324",
		"agents/beta.md":    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"graph.json":        "b91ed807f119f72eba7fa85d1610ee002e22f124618b3a4d0d06680dc1452019",
	}
	cases := []struct {
		name, manifest       string
		format               tar.Format
		entries, directories int
		historyBytes         int64
		schedule             string
	}{
		{
			name: "valid-definition-pax.agentx", manifest: "8b89e1da62dd0916f0dba72971c24a00a45ece476f2e034be03d6d93bcb059a7",
			format: tar.FormatPAX, entries: 6,
		},
		{
			name: "valid-prepared-ustar.agentx", manifest: "a1b15693b803a230e4bb65168ff4117374455510af91958ed9d7d7587fa2f3ed",
			format: tar.FormatUSTAR, entries: 14, directories: 3, historyBytes: 836,
			schedule: `{"trigger":"daily 10:00","runner":"daemon"}`,
		},
	}
	for _, fixture := range cases {
		data := testAgentxCorpusFixture(t, fixture.name)
		headers := testAgentxCorpusHeaders(t, testAgentxCorpusExpanded(t, data))
		if len(headers) != fixture.entries || headers[0].Name != "agentx.json" {
			t.Fatalf("%s has the wrong logical tar sequence", fixture.name)
		}
		directories := 0
		for _, header := range headers {
			if header.Format != fixture.format {
				t.Fatalf("%s is missing its independent tar dialect", fixture.name)
			}
			if header.Typeflag == tar.TypeDir {
				directories += 1
			}
			if fixture.format == tar.FormatPAX && (len(header.PAXRecords) != 1 ||
				header.PAXRecords["mtime"] != "0.000000001" || header.ModTime.Unix() != 0 || header.ModTime.Nanosecond() != 1) {
				t.Fatalf("%s lost the fixed decimal PAX mtime", fixture.name)
			}
		}
		if directories != fixture.directories {
			t.Fatalf("%s has %d directory headers", fixture.name, directories)
		}
		archive, err := readAgentxArchive(bytes.NewReader(data), nil)
		if err != nil || archive == nil || archive.definition == nil {
			t.Fatalf("%s did not hand off a verified definition: %v", fixture.name, err)
		}
		manifest, _ := agentxSha256(fixture.manifest)
		if archive.sourceSha256 != sha256.Sum256(data) || sha256.Sum256(archive.manifest) != manifest ||
			string(archive.schedule) != fixture.schedule || archive.definition.Trusted || archive.definition.Favorite {
			t.Fatalf("%s changed the source, metadata or trust", fixture.name)
		}
		if fixture.historyBytes == 0 && archive.historyByteCount != nil ||
			fixture.historyBytes != 0 && (archive.historyByteCount == nil || *archive.historyByteCount != fixture.historyBytes) {
			t.Fatalf("%s changed the absence or size of history", fixture.name)
		}
		expectedMembers := len(definitionDigests)
		if fixture.schedule != "" {
			expectedMembers += 1
			digest, _ := agentxSha256("77a603b4f7e7a840d7f0bde56d1847e4d7cffe78d93c6acddb5255fae01685db")
			if archive.memberSha256["schedule.json"] != digest {
				t.Fatalf("%s lost its exact schedule digest", fixture.name)
			}
		}
		if len(archive.memberSha256) != expectedMembers {
			t.Fatalf("%s has missing or extra retained member digests", fixture.name)
		}
		for name, encoded := range definitionDigests {
			digest, _ := agentxSha256(encoded)
			if archive.memberSha256[name] != digest {
				t.Fatalf("%s has the wrong retained digest for %s", fixture.name, name)
			}
		}
		if len(archive.definition.Agents) != 2 || archive.definition.Agents[0].Spec.Name != "beta" ||
			archive.definition.Agents[0].Spec.Instructions != "" || archive.definition.Agents[1].Spec.Name != "alpha" ||
			archive.definition.Agents[1].Spec.Instructions != "  List\nfirst  " ||
			len(archive.graph.edges) != 2 || archive.graph.edges[0].From != "beta" || archive.graph.edges[1].From != "alpha" {
			t.Fatalf("%s changed definition content or graph order", fixture.name)
		}
		want, _ := agentxSha256("ef993cd07c23f2e35dca96caa2cb26f31ba627e073cc14bf786c1d50faf11dcb")
		if digest, err := ProgramManifestSha256(archive.definition); err != nil || digest != want {
			t.Fatalf("%s changed the absent-declaration execution digest: %v", fixture.name, err)
		}
	}
}

// Distinguishes raw member refusals from later definition and inventory refusals.
func TestAgentxCorpusRefusesHostileMembers(t *testing.T) {
	cases := []struct {
		name            string
		rule, alternate agentxRefusal
		early           bool
	}{
		{name: "reject-absolute-path.agentx", rule: "unlisted archive file", alternate: "archive header", early: true},
		{name: "reject-dot-dot.agentx", rule: "archive agent name", early: true},
		{name: "reject-symlink.agentx", rule: agentxRefusal("archive member type"), early: true},
		{name: "reject-hardlink.agentx", rule: agentxRefusal("archive member type"), early: true},
		{name: "reject-device.agentx", rule: agentxRefusal("archive member type"), early: true},
		{name: "reject-fifo.agentx", rule: agentxRefusal("archive member type"), early: true},
		{name: "reject-duplicate-name.agentx", rule: agentxRefusal("duplicate archive path"), early: true},
		{name: "reject-nfc-alias.agentx", rule: agentxRefusal("archive path length or encoding"), early: true},
		{name: "reject-non-nfc-name.agentx", rule: agentxRefusal("archive path length or encoding"), early: true},
		{name: "reject-overlong-name.agentx", rule: agentxRefusal("archive path length or encoding"), early: true},
		{name: "reject-agent-name.agentx", rule: agentxRefusal("archive agent name"), early: true},
		{name: "reject-unlisted-member.agentx", rule: agentxRefusal("unlisted archive file")},
		{name: "reject-inventory-hash.agentx", rule: agentxRefusal("archive file digest")},
		{name: "reject-unknown-format.agentx", rule: agentxRefusal("archive format")},
		{name: "reject-signature.agentx", rule: agentxRefusal("unlisted archive file"), early: true},
		{name: "reject-sparse-pax.agentx", rule: agentxRefusal("sparse archive member"), early: true},
	}
	for _, fixture := range cases {
		data := testAgentxCorpusFixture(t, fixture.name)
		settings := DefaultProgramSettings()
		raw := testAgentxCorpusExpanded(t, data)
		stream := &agentxTarStream{limit: &agentxByteLimit{
			reader: bytes.NewReader(raw), remaining: int64(len(raw)), refusal: "expanded archive bytes",
		}}
		members, stageErr := readAgentxMembers(stream, settings)
		rule := fixture.rule
		if fixture.early {
			if fixture.alternate != "" && errors.Is(stageErr, fixture.alternate) {
				rule = fixture.alternate
			}
			if members != nil || !errors.Is(stageErr, rule) || stageErr.Error() != rule.Error() {
				t.Fatalf("%s reached later review or failed for the wrong rule: %v", fixture.name, stageErr)
			}
		} else if members == nil || stageErr != nil {
			t.Fatalf("%s failed before its definition or inventory check: %v", fixture.name, stageErr)
		}
		if fixture.name == "reject-nfc-alias.agentx" {
			const decomposed, composed = "agents/e\u0301.md", "agents/\u00e9.md"
			headers := testAgentxCorpusHeaders(t, raw)
			if len(headers) != 8 || headers[6].Name != decomposed || headers[7].Name != composed ||
				!bytes.Contains(raw, []byte("path="+decomposed+"\n")) || !bytes.Contains(raw, []byte("path="+composed+"\n")) {
				t.Fatal("alias fixture lost either exact raw tar header spelling")
			}
		}
		err := requireAgentxRefused(t, fixture.name, data, settings, rule)
		if err.Error() != rule.Error() || strings.Contains(err.Error(), "agentx-synthetic-only") ||
			strings.Contains(err.Error(), "synthetic fixture marker") {
			t.Fatalf("%s did not return only its refusal rule", fixture.name)
		}
	}
}

// Checks exact and one-below bounds and a corruption at the end of an otherwise complete archive.
func TestAgentxCorpusEnforcesBoundsAndWholeRead(t *testing.T) {
	cases := []struct {
		name string
		rule agentxRefusal
		set  func(*ProgramSettings, int64)
		size int64
	}{
		{
			name: "valid-definition-pax.agentx", rule: "compressed archive bytes", size: 911,
			set: func(settings *ProgramSettings, size int64) { settings.CompressedMaxByteCount = size },
		},
		{
			name: "expanded-padding.agentx", rule: "expanded archive bytes", size: 36864,
			set: func(settings *ProgramSettings, size int64) { settings.ExpandedMaxByteCount = size },
		},
		{
			name: "valid-prepared-ustar.agentx", rule: "archive entry count", size: 14,
			set: func(settings *ProgramSettings, size int64) { settings.EntryMaxCount = int(size) },
		},
	}
	for _, fixture := range cases {
		data := testAgentxCorpusFixture(t, fixture.name)
		settings := DefaultProgramSettings()
		fixture.set(settings, fixture.size)
		archive, err := readAgentxArchive(bytes.NewReader(data), settings)
		if err != nil || archive == nil || archive.sourceSha256 != sha256.Sum256(data) {
			t.Fatalf("%s failed at its exact corpus bound: %v", fixture.name, err)
		}
		fixture.set(settings, fixture.size-1)
		if err := requireAgentxRefused(t, fixture.name, data, settings, fixture.rule); err.Error() != fixture.rule.Error() {
			t.Fatalf("%s did not return only its limit rule", fixture.name)
		}
	}
	good := testAgentxCorpusFixture(t, "valid-definition-pax.agentx")
	late := testAgentxCorpusFixture(t, "reject-late-checksum.agentx")
	want := bytes.Clone(good)
	want[len(want)-8] ^= 0x80
	if !bytes.Equal(late, want) {
		t.Fatal("late refusal fixture changed more than the one gzip CRC bit")
	}
	rule := agentxRefusal("gzip trailer")
	if err := requireAgentxRefused(t, "late checksum", late, nil, rule); err.Error() != rule.Error() {
		t.Fatal("late checksum did not return only its trailer rule")
	}
}
