//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

type testAgentxWorkVector struct {
	name, compressed, sourceSha, manifestSha, executionSha string
	done                                                   int64
	budget                                                 uint64
	refused                                                bool
}

func TestAgentxWorkPreviewArchivedVectors(t *testing.T) {
	if _, err := ProgramManifestSha256(nil); !errors.Is(err, ErrProgramInvalid) || err.Error() != "program invalid: no manifest" {
		t.Fatalf("legacy nil manifest: %v", err)
	}
	for _, test := range testAgentxWorkPreviewVectors {
		compressed, err := base64.StdEncoding.DecodeString(test.compressed)
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(compressed)); got != test.sourceSha {
			t.Fatalf("%s original archive: %s", test.name, got)
		}
		// Import reads a declaration into the definition only when the execution manifest can bind it.
		legacy, legacyErr := readAgentxArchive(bytes.NewReader(compressed), nil)
		if test.refused {
			if legacy != nil || !errors.Is(legacyErr, agentxRefusal("archive execution manifest")) {
				t.Fatalf("%s ordinary reader admitted unbound work: %+v, %v", test.name, legacy, legacyErr)
			}
		} else if legacyErr != nil || legacy == nil {
			t.Fatalf("%s ordinary reader refused the archive: %v", test.name, legacyErr)
		}
		preview, err := readAgentxWorkPreview(bytes.NewReader(compressed), nil)
		if test.refused {
			if preview != nil || !errors.Is(err, agentxRefusal("archive execution manifest")) {
				t.Fatalf("%s unbound work produced a preview: %+v, %v", test.name, preview, err)
			}
			continue
		}
		if err != nil || preview == nil || preview.archive == nil || preview.archive.definition == nil {
			t.Fatalf("%s preview: %+v, %v", test.name, preview, err)
		}
		clear(compressed)
		archive := preview.archive
		if fmt.Sprintf("%x", archive.sourceSha256) != test.sourceSha ||
			fmt.Sprintf("%x", sha256.Sum256(archive.manifest)) != test.manifestSha {
			t.Fatalf("%s did not retain the original archive digest and manifest", test.name)
		}
		var original struct {
			Files map[string]string `json:"files"`
		}
		if err := json.Unmarshal(archive.manifest, &original); err != nil || len(original.Files) != len(archive.memberSha256) {
			t.Fatalf("%s manifest inventory: %v", test.name, err)
		}
		for name, want := range original.Files {
			if got := fmt.Sprintf("%x", archive.memberSha256[name]); got != want {
				t.Errorf("%s member %s: %s, want %s", test.name, name, got, want)
			}
		}
		if archive.definition.Trusted || archive.definition.Favorite || archive.definition.Entry != "alpha" ||
			!slices.Equal(archive.graph.nodes, []string{"alpha", "beta"}) || len(archive.graph.edges) != 2 {
			t.Fatalf("%s lost its untrusted graph definition: %+v", test.name, archive.definition)
		}
		if test.budget != 0 {
			budget := archive.definition.Agents[0].Spec.Budget
			if budget == nil || budget.RunNanoUsd != test.budget {
				t.Fatalf("%s changed the exact archive budget: %+v", test.name, budget)
			}
		}
		if test.done == 0 {
			if preview.declaredWork != nil || !bytes.Equal(archive.manifest, legacy.manifest) ||
				archive.sourceSha256 != legacy.sourceSha256 || !slices.Equal(archive.graph.edges, legacy.graph.edges) {
				t.Fatalf("%s changed the legacy review", test.name)
			}
			legacyHash, err := ProgramManifestSha256(legacy.definition)
			if test.executionSha == "" {
				if !errors.Is(err, ErrProgramInvalid) {
					t.Fatalf("%s legacy unrepresentable budget: %v", test.name, err)
				}
			} else if err != nil || fmt.Sprintf("%x", legacyHash) != test.executionSha {
				t.Fatalf("%s legacy execution hash: %x, %v", test.name, legacyHash, err)
			}
		} else {
			work := preview.declaredWork
			if work == nil || work.Goal != "Check files" || work.OpenEnded || len(work.Steps) != 1 ||
				work.Steps[0].State != AgentWorkDoing || work.Steps[0].Note != "" ||
				work.Steps[0].Count == nil || work.Steps[0].Count.Done != test.done {
				t.Fatalf("%s declared work changed: %+v", test.name, work)
			}
			if !reflect.DeepEqual(legacy.definition.DeclaredWork, work) {
				t.Fatalf("%s import and preview read different declarations", test.name)
			}
			if imported, err := ProgramManifestSha256(legacy.definition); err != nil || fmt.Sprintf("%x", imported) != test.executionSha {
				t.Fatalf("%s imported execution hash: %x, %v", test.name, imported, err)
			}
		}
		if test.executionSha == "" {
			if preview.executionSha256 != nil {
				t.Fatalf("%s invented an execution binding", test.name)
			}
		} else if preview.executionSha256 == nil || fmt.Sprintf("%x", *preview.executionSha256) != test.executionSha {
			t.Fatalf("%s execution binding: %x, want %s", test.name, preview.executionSha256, test.executionSha)
		}
	}
}

func testAgentxPreviewMembers() []agentxTestMember {
	members := testAgentxMembers()
	members[2].data = bytes.Replace(members[2].data, []byte("9007199254740993"), []byte("9007199254740994"), 1)
	return members
}

func testAgentxAppendManifestFields(manifest []byte, fields string) []byte {
	end := bytes.LastIndexByte(manifest, '}')
	extended := append(bytes.Clone(manifest[:end]), ',')
	extended = append(extended, fields...)
	return append(extended, manifest[end:]...)
}

// Import refuses for the same reason: it reads the declaration with the same rules.
func requireAgentxWorkPreviewRefused(t *testing.T, label string, compressed []byte, rule error) {
	t.Helper()
	preview, err := readAgentxWorkPreview(bytes.NewReader(compressed), nil)
	if preview != nil || !errors.Is(err, errAgentxRefused) || !errors.Is(err, rule) {
		t.Fatalf("%s: preview present %t, refusal %v, want %v", label, preview != nil, err, rule)
	}
	if strings.Contains(err.Error(), "synthetic-private-preview-value") {
		t.Fatal("refusal exposed archive text")
	}
	requireAgentxRefused(t, label+" on import", compressed, nil, rule)
}

func TestAgentxWorkPreviewBoundsWorkAtTheSelectedValue(t *testing.T) {
	programWorkByteCount := DefaultProgramSettings().DeclaredWorkMaxByteCount
	const start = `{"goal":"Review","steps":[`
	const end = "]}"
	makeWork := func(size int) string {
		return start + strings.Repeat(" ", size-len(start)-len(end)) + end
	}
	raw, _ := testAgentxTar(t, testAgentxPreviewMembers(), func(manifest []byte) []byte {
		return testAgentxAppendManifestFields(manifest, `"work" : `+makeWork(programWorkByteCount))
	})
	preview, err := readAgentxWorkPreview(bytes.NewReader(testAgentxGzip(t, raw)), nil)
	if err != nil || preview == nil || preview.declaredWork == nil || len(preview.declaredWork.Steps) != 0 ||
		preview.executionSha256 == nil {
		t.Fatalf("exactly bounded work: %+v, %v", preview, err)
	}
	raw, _ = testAgentxTar(t, testAgentxPreviewMembers(), func(manifest []byte) []byte {
		return testAgentxAppendManifestFields(manifest, `"work":`+makeWork(programWorkByteCount+1))
	})
	requireAgentxWorkPreviewRefused(t, "one excess Work byte", testAgentxGzip(t, raw), agentxRefusal("archive declared work bytes"))

	var names strings.Builder
	names.WriteByte('{')
	for i := 0; names.Len() <= programWorkByteCount+1; i++ {
		fmt.Fprintf(&names, `"key-%d":0,`, i)
	}
	names.WriteString(`"tail":0,"tail":1}`)
	raw, _ = testAgentxTar(t, testAgentxPreviewMembers(), func(manifest []byte) []byte {
		return testAgentxAppendManifestFields(manifest, `"work":`+names.String())
	})
	requireAgentxWorkPreviewRefused(t, "duplicate beyond the Work byte boundary", testAgentxGzip(t, raw), agentxRefusal("archive declared work bytes"))

	raw, _ = testAgentxTar(t, testAgentxPreviewMembers(), func(manifest []byte) []byte {
		replacement := `"\u0077ork"` + " \t\n : \r\n " + `{"goal":"Review"},"created":"` + strings.Repeat("x", programWorkByteCount+1) + `"`
		return bytes.Replace(manifest, []byte(`"created": "2026-12-02T00:00:00Z"`), []byte(replacement), 1)
	})
	small, err := readAgentxWorkPreview(bytes.NewReader(testAgentxGzip(t, raw)), nil)
	if err != nil || small == nil || small.declaredWork == nil || small.executionSha256 == nil ||
		*small.executionSha256 != *preview.executionSha256 {
		t.Fatalf("small escaped Work with large trailing metadata: %+v, %v", small, err)
	}
}

func TestAgentxWorkPreviewRefusesAmbiguousManifest(t *testing.T) {
	const work = `"work":{"goal":"Review"}`
	var steps strings.Builder
	steps.WriteString(`"work":{"goal":"Review","steps":[`)
	for i := range DefaultProgramSettings().DeclaredWorkStepMaxCount + 1 {
		if i != 0 {
			steps.WriteByte(',')
		}
		fmt.Fprintf(&steps, `{"id":"step-%d","title":"Review","state":"todo"}`, i)
	}
	steps.WriteString("]}")
	for _, test := range []struct {
		name   string
		fields string
		rule   agentxRefusal
	}{
		{name: "unknown before work", fields: `"future":"synthetic-private-preview-value",` + work, rule: "archive manifest"},
		{name: "unknown after work", fields: work + `,"future":"synthetic-private-preview-value"`, rule: "archive manifest"},
		{name: "duplicate escaped work name", fields: work + `,"\u0077ork":{"goal":"Other"}`, rule: "archive manifest"},
		{name: "case variant", fields: `"Work":{"goal":"Review"}`, rule: "archive manifest"},
		{name: "null", fields: `"work":null`, rule: "archive declared work"},
		{name: "not an object", fields: `"work":[]`, rule: "archive declared work"},
		{name: "empty object", fields: `"work":{}`, rule: "archive declared work"},
		{name: "nested claim", fields: `"work":{"goal":"Review","source":"synthetic-private-preview-value"}`, rule: "archive declared work"},
		{name: "numeric count", fields: `"work":{"goal":"Review","steps":[{"id":"task","title":"Review","state":"todo","count":{"done":0,"total":"1"}}]}`, rule: "archive declared work"},
		{name: "step count", fields: steps.String(), rule: "archive declared work"},
	} {
		raw, _ := testAgentxTar(t, testAgentxPreviewMembers(), func(manifest []byte) []byte {
			return testAgentxAppendManifestFields(manifest, test.fields)
		})
		requireAgentxWorkPreviewRefused(t, test.name, testAgentxGzip(t, raw), test.rule)
	}
	raw, _ := testAgentxTar(t, testAgentxPreviewMembers(), func(manifest []byte) []byte {
		return append(testAgentxAppendManifestFields(manifest, work), []byte("{}")...)
	})
	requireAgentxWorkPreviewRefused(t, "trailing JSON value", testAgentxGzip(t, raw), agentxRefusal("archive manifest"))
}

func TestAgentxWorkPreviewRequiresTheWholeArchive(t *testing.T) {
	withWork := func(manifest []byte) []byte {
		return append([]byte(`{"work":{"goal":"Review"},`), manifest[1:]...)
	}
	members := testAgentxPreviewMembers()
	members[2].claimedDigest = strings.Repeat("0", sha256.Size*2)
	raw, _ := testAgentxTar(t, members, withWork)
	requireAgentxWorkPreviewRefused(t, "stale inventory after work", testAgentxGzip(t, raw), agentxRefusal("archive file digest"))

	members = testAgentxPreviewMembers()
	raw, _ = testAgentxTar(t, members[:len(members)-1], withWork)
	requireAgentxWorkPreviewRefused(t, "graph's missing instructions", testAgentxGzip(t, raw), agentxRefusal("archive graph agent files"))

	for _, test := range []struct {
		member int
		rule   agentxRefusal
	}{
		{member: 1, rule: "archive graph"},
		{member: 2, rule: "archive agent spec"},
	} {
		members = testAgentxPreviewMembers()
		members[test.member].data = testAgentxAppendManifestFields(members[test.member].data, `"work":{"goal":"Other"}`)
		raw, _ = testAgentxTar(t, members, withWork)
		requireAgentxWorkPreviewRefused(t, "work in another typed member", testAgentxGzip(t, raw), test.rule)
	}

	raw, _ = testAgentxTar(t, testAgentxPreviewMembers(), withWork)
	trailer := testAgentxGzip(t, raw)
	trailer[len(trailer)-8] ^= 0x80
	requireAgentxWorkPreviewRefused(t, "gzip checksum", trailer, errAgentxRefused)
	requireAgentxWorkPreviewRefused(t, "tar footer", testAgentxGzip(t, raw[:len(raw)-agentxTarBlockSize]), agentxRefusal("tar end blocks"))
	extra := append(bytes.Clone(raw), 'x')
	requireAgentxWorkPreviewRefused(t, "trailing data", testAgentxGzip(t, extra), agentxRefusal("data after the tar end"))

	for _, name := range []string{"SIGNATURE", "work.json"} {
		members = append(testAgentxPreviewMembers(), testAgentxFile(name, `{"goal":"Review"}`))
		raw, _ = testAgentxTar(t, members, withWork)
		requireAgentxWorkPreviewRefused(t, name, testAgentxGzip(t, raw), agentxRefusal("unlisted archive file"))
	}
}

func TestAgentxWorkPreviewDoesNotUseOpaqueClaims(t *testing.T) {
	const work = `{"work":{"goal":"Other"}}`
	members := testAgentxPreviewMembers()
	members[3].data = []byte(work)
	members = append(members, testAgentxFile("sessions/entry.jsonl", work+"\n"), testAgentxFile("schedule.json", work))
	raw, _ := testAgentxTar(t, members, func(manifest []byte) []byte {
		return bytes.Replace(manifest, []byte(`"created": "2026-12-02T00:00:00Z"`), []byte(`"created":`+work), 1)
	})
	preview, err := readAgentxWorkPreview(bytes.NewReader(testAgentxGzip(t, raw)), nil)
	if err != nil || preview == nil || preview.declaredWork != nil || preview.executionSha256 == nil {
		t.Fatalf("opaque claims changed work presence: %+v, %v", preview, err)
	}
	if preview.archive.historyByteCount == nil || *preview.archive.historyByteCount != int64(len(work)+1) ||
		string(preview.archive.schedule) != work ||
		preview.archive.definition.Agents[0].Spec.Instructions != work {
		t.Fatal("the archive lost its ordinary metadata or instructions")
	}
	if _, kept := preview.archive.memberSha256["sessions/entry.jsonl"]; kept {
		t.Fatal("the preview exposed a history member in the definition inventory")
	}
}

func TestAgentxWorkPreviewOwnsAndBindsStepOrder(t *testing.T) {
	const a = `{"id":"a","title":"First","state":"todo"}`
	const b = `{"id":"b","title":"Second","state":"todo"}`
	read := func(first, second string) *agentxWorkPreview {
		t.Helper()
		raw, _ := testAgentxTar(t, testAgentxPreviewMembers(), func(manifest []byte) []byte {
			return testAgentxAppendManifestFields(manifest, `"work":{"goal":"Review","steps":[`+first+","+second+"]}")
		})
		preview, err := readAgentxWorkPreview(bytes.NewReader(testAgentxGzip(t, raw)), nil)
		if err != nil || preview == nil || preview.executionSha256 == nil || preview.declaredWork == nil ||
			len(preview.declaredWork.Steps) != 2 {
			t.Fatalf("ordered work preview: %+v, %v", preview, err)
		}
		return preview
	}
	original := read(a, b)
	replayed := read(a, b)
	reordered := read(b, a)
	original.declaredWork.Steps[0].Title = "Changed"
	if replayed.declaredWork.Steps[0].Title != "First" || *replayed.executionSha256 != *original.executionSha256 ||
		*reordered.executionSha256 == *replayed.executionSha256 || reordered.declaredWork.Steps[0].Id != "b" {
		t.Fatal("the archive shared preview state or failed to bind declared step order")
	}
}

// The compressed fixtures were assembled independently of the Go archive and Work readers.
var testAgentxWorkPreviewVectors = []testAgentxWorkVector{
	{
		name: "absent_legacy",
		compressed: "H4sIAAAAAAAC/+1XS4/bNhD2Ob9C4Nmb8iWR9KWnAD30lgABUgTBkByu1cqSKsmbDRb73zuSd727boECQWIjCD8YpkjNg5LmmxnC" +
			"NbbT7es/x65dfS9wQqX1MhJOR6GEeLw+rAsupFwVfHUG7McJBnK/+jlxx8KAMGFkGya5rK6EvOLyHeeb5feBrVnEMQx1P9VdS0Jv" +
			"v7TTFqc6FDCEbX2DRT/gTY2fi1TfTvsBSYNCavhCstD0W6B5qhsc2eaOwRxt4y/L+hJzJGSNdqri3laAFnjiAqJCz6WvKiwdCqF1" +
			"pcrKWV96yZ1N1hgXBYSkUxSW7L8wu5sfBRB0LK0tk7bWRC4jCPIhk1HSlk6BCQmUihaccaAgJmFNEJgMd4Lknox6nI5bVcp5bjW3" +
			"PMgQbQSVEJUJ2sQYdIJy9iWCJ+/GSjAiofc+yUD7txzNidVlp6g8D1pLeq4ggtAOkk86WOeq5J3U0gBqgbrSzjulA2hXOie8saX0" +
			"tizJ5vUA/fZxjxJ8ZUtdhVB5K5FLEUVVuVBixBCDCZJeopEOTSmTFEpK7W3inqScSlVg9/S9umEHE9uINauXwIADM6/+4+8RtI+6" +
			"7fcTfec/7thfdTsrTng70Y0Wdkizv/dIYbFm/dDtejLP3m9hKqauaOpx+pXdf1w/6j1IHDXf3MKub+bQ6mGgF8g27b5p1mzs9kOY" +
			"Bdj9KuNr8BQ7q0vlf04h+DL/c2OUyfn/PPkf4zUeSJuIdc+y9gMXG9i3YUsiRDdESjFyzaaObsw5jLLFUW+ZH9V2OI5w/UxNPKgd" +
			"zM9kb7u4eD56XCx8zFQ+I/5VkS/Af6H4Sf8nJA2Z/2fhv99TAjhW1B1xspnpO49XcKjWc/82Z4IuQEMrQ7dM3yxd3szqrlloPIt9" +
			"om4yZg7/mPzfxYvUfy6q0/NfpfL57ywoit+p+X6V6mGciiLz4Sfl//GUewn+U7U/rf9clpn/l6///kX9xzY0cINPHcBv2PQ4PGsB" +
			"ct3/kfn/ncr//9f/02vBdSky/zMyMjIyMjIyMjIyMjIyMjK+Bf4BoELFkAAoAAA=",
		sourceSha:    "f2f5a2768a99e0b0e35b96f1e65e92f3847cd81cd58ab7e2a2a0ca18c5ff00a9",
		manifestSha:  "ebffd2878f74521844c0ccc7eec20f2cf3ee69856964d261a59f7edb1679cb00",
		executionSha: "ef993cd07c23f2e35dca96caa2cb26f31ba627e073cc14bf786c1d50faf11dcb",
	},
	{
		name: "absent_work_representable_wide_budget",
		compressed: "H4sIAAAAAAAC/+1XW2/sNBDeZ35F5Oct+JbY3hdeOBIPiAcuQgIdobE97gaySciltKr635lk2227ICEhzhZ0/Gm1jpOZsZ3MN58N" +
			"19hOt5/+Mnbt5kOBEyqt15Zw3golxNP18b7gQspNwTcXwDxOMNDwm48T9ywMCBNGtmOSy+pKyCsuv+N8t/5+ZFsWcQxD3U9115LR" +
			"t3fttMepDgUMYV/fYNEPeFPj70Wqb6d5QPKglBruyBaafg/UT3WDI9vdM1iybfxsvb/m3GLkSi+NCVgJnbiyGKtko47BoNTaQXLc" +
			"6yr5SkSj0SQtSuFd6SQoaZwNFP9V2MOyFEDQsbS2TNpaE7mMICruZTJK2tIpMCGBUtGCMw4UxCSsCQKT4U6Q3XNQj9Npqko5z63m" +
			"lgcZoo2gEqIyQZsYg05QLmOJ4Gl0YyUYkdB7n2SoVGk5mrOo60xReR60ls6mIIJYFuyTDtY5WrOTWhpALVBX2nmndABNa3fCG1tK" +
			"b8uSYl4P0O+f5ijBV7bUVQiVtxK5FFFUlQslRgz0UoP0khvp0JQySaGk1N4m7snKqVQF9kDfqxsOMLGd2LJ6TQw4MvPqL/6eQPOo" +
			"236e6Dv/dM9+rdvFccLbiR60cEDq/TYjpcWW9UN36Ck8+2EPUzF1RVOP0+fs4f32ye/R4uT57hYOfbOkVg8DvUC2a+em2bKxm4ew" +
			"GLCHTcY/wXPubN6q/nNKwdf1nxujTK7/l6n/GK/xSNpErHtRtR+52MDchj2ZEN0QqcTILZs6erDUMKoWJ7+1f3I74DjC9Qs38eh2" +
			"DL+Qve3iOvJpxDXC+0zlC+JPivwW/OfybP8nJDWZ/xfhv5+pAEzL7uwLuPsa2u77kfjLt+ybuT11HdVk4ZwstdHcOU2bhAOxt1mI" +
			"vrRXcNT1Zae31IwuQEN3hm7tvlv3gwv/u2Yl/GL2M+07Y2b7f4n/h/gm+s9FdX7+q1Q+/10ERfEVbb4/SfUwTkWR+fCR8v90yn0L" +
			"/pPan+s/l2Xm/2X1/3iifq3q/pWqYxsauMFnXf8Smx6HF8Ke1fz/zP8PJP9/r//n14LrUmT+Z2RkZGRkZGRkZGRkZGRkZPwb+AOl" +
			"EHLBACgAAA==",
		sourceSha:    "f6d90222eba8b74b80d2020e14b233600bccf618b8d7bfad42a7852dea0bc390",
		manifestSha:  "e84aaf75938a3e195ffbadda4caa02ae7e5990c7ca9233e92ad0e29222b18d9e",
		executionSha: "eb00a6e97e3189504b1e7ca7bdae6ff8c06d8c70a9597959cf058a24749e26a3",
		budget:       9007199254740994,
	},
	{
		name: "absent_work_unrepresentable_budget_unbound",
		compressed: "H4sIAAAAAAAC/+1XW2/sNBDeZ35F5Oct+JbY3hdeOBIPiAcuQgIdobE97gaySciltKr635lk2227ICEhzhZ0/Gm1jp2Z8SXzzYzh" +
			"Gtvp9tNfxq7dfChwQqX12hLOW6GEeHo+jgsupNwUfHMBzOMEA02/+Thxz8KAMGFkOya5rK6EvOLyO8536+9HtmURxzDU/VR3LQl9" +
			"e9dOe5zqUMAQ9vUNFv2ANzX+XqT6dpoHJA1yqeGOZKHp90D9VDc4st09g8Xbxs/W8dXnSMgG6V1VOqutVx6wSr5EtN5ZwdEalYKW" +
			"VfQ0hFGXqFy0KnIByMuKa+fJ/iuzh2UrgKBjaW2ZtLUmchlBVNzLZJS0pVNgQgKlogVnHCiISVgTBCbDnSC5Z6Mep9NSlXKeW80t" +
			"DzJEG0ElRGWCNjEGnaBc5hKBNgHGSjAiofc+yVCp0nI0Z1bXlaLyPGgtnU1BBKEdJJ90sM7RQTippQHUAnVFW3VKB9CudE54Y0vp" +
			"bVmSzesB+v3TGiX4ypa6CqHyViKXIoqqcqHEiCEGQ6ctuZEOTSmTFEpK7W3inqScSlVgD/S9uuEAE9uJLatXx4AjM6/+4u8JtI66" +
			"7eeJvvNP9+zXul0UJ7yd6EULB6TebzOSW2xZP3SHnsyzH/YwFVNXNPU4fc4e3m+f9B4lTprvbuHQN4tr9TDQAbJdOzfNlo3dPIRF" +
			"gD1sMv4Jnn1n81bxn5MLvo7/3Bhlcvy/TPzHeI1H0iZi3Yuo/cjFBuY27EmE6IZIIUZu2dTRiyWGUbQ46a39k9oBxxGuX6iJR7Wj" +
			"+YXsbRfXmU8zrhbeZypfEH/KyG/Bfy7P6j8hqcn8vwj//UwBYFqqsy/g7mtou+9H4i/fsm/m9tR1FJOFc7LURnPnFBUJB2JvsxB9" +
			"aa/gmNeXSm+JGV2AhkaGbu2+W+vBhf9dsxJ+EfuZ6s6Y2f5f4v8hvkn+56I6v/9VKt//LoKi+IqK709SPYxTUWQ+fKT8P91y34L/" +
			"lO3P8z+XZeb/ZfP/8Ub9Oqv7V1kd29DADT7n9S+x6XF4kdhzNv8/8/8Dpf+/z//nz4LrUmT+Z2RkZGRkZGRkZGRkZGRkZPwb+AP1" +
			"Na3SACgAAA==",
		sourceSha:   "646158feafded5fd9e1fd79ad218ef85de78ebea37a6b2fde6f420bcb276c1da",
		manifestSha: "285a40afdd0ac38df02615d00d69efc83ae5f31b59217fb160d2f60ee54ab178",
		budget:      9007199254740993,
	},
	{
		name: "present_wide_0",
		compressed: "H4sIAAAAAAAC/+1YS2/jNhD2ub9C0Nlp+ZJI+tJDsUAPvW2BAi2Cgo+hrUaWVInKZhH4v3coO07iLdBL19nF8oNhiuLMcETON0PJ" +
			"bKGLD9//NfXd6nOBIGohlhZx2dKqrp6uj/cpobxaFWR1BcxTNCNOv/o28Vi6EUwEX25KRlh9Q9kNYb8Ssll+v5fr0sPkxmaITd+h" +
			"0PuPXdxBbFxhRrdr7qEYRrhv4EMRmoc4j4AaGFLjR5Q17bAz2A9NC1O5eSxNirbph+X+EnMopKTQvCZW1QaUIYFQ4zlYwmxdQ6WB" +
			"UiFqXtVa2coyolVQUmpPjQsieKrQ/iuz+/QoBozwlVJVEEpJT5g3FOdgQXKmKs2NdMFw7pXRUhtufKBKOgpBEk1R7tmohXh2lXNt" +
			"iRJEEcecV97wAMClE9J7J4Kp0lzUWZxdKmYkDWCtDcyh/4qAvLC6eArcEicEw+dy1FGhTbBBOKV1HaxmgkkDgoKohbaaC2eErrSm" +
			"VqqKWVVVaHM7mmH35CMztlaVqJ2rrWJAGPW0rrWrwIPzTjqGiyiZBlmxwChnTFgViEUpzUPtygPuVz/uTSw3dF02S2CYIzNv/uXv" +
			"CehH0w1zxH3+47G8a7qkGOEh4kBn9oC9v2fAsFiXw9jvBzRf/rYzsYh90TZT/LE83K6f9E4SZ813D2Y/tCm0BjPiApabbm7bdTn1" +
			"8+iSAI586Me7FGPb3rR456cduLviGHkoGGE4eub6Oek/lr7vkqYmRFKtWSWkINiicOzjYkIzxrlkhKcFlRK3MO3g3DXJ96Plw2mF" +
			"Jme6ZRqkEnZ933TbZKmJbeq/x+GTL4fbw+EL4v9z7KzeKv8TDMHX+Z9IyWXO/9fJ/+C3cKRGQNa9yNonLrZm7tzuyCIATDEsMQQH" +
			"Ug5DApz1lv5ZbQ/TZLYv1OhJ7Wg+kb3r/TLzecbFwu1hlXE1fFKR34D/lJOL8x9l2GT+X4X/dsYEcK6oe+Rkqn1Le2OO1TpVrpQJ" +
			"eod1cV2O/dJ9t5zyEqv7dqFxEvsTT5M+c/jr5P/ev0n9J7S+fP+rOcv8vwaK4hc8fH8XmnGKRZH58I3y//yW+xb8x2p/Wf8Jy99/" +
			"voD6b1/Vf+hca+7h+QTwM7QDjC+OALnuf838/0zl/7/r/+U1JaKimf8ZGRkZGRkZGRkZGRkZGRkZ/wf+AfpVX4IAKAAA",
		sourceSha:    "b9e22ee0ccb403b0e45f36d33a411589ef4238631cac6ecafd1df5bd8d84a2e1",
		manifestSha:  "3a0c9c34d169e25cf63361df0dd05f211357a27e0a2ab615475d1865959ce113",
		executionSha: "cd1ab0b0eab9cad012f0e6f5604501e42120b918f868b74cc12cb4df30234d19",
		done:         9007199254740992,
	},
	{
		name: "present_wide_1",
		compressed: "H4sIAAAAAAAC/+1YS2/jNhD2ub9C0Nlp+ZJI+tJDsUAPvW2BAi2Cgo+hrUaWVInKZhH4v3coO07iLdBL19nF8oNhiuLMcETON0PJ" +
			"bKGLD9//NfXd6nOBIGohlhZx2dKqrp6uj/cpobxaFWR1BcxTNCNOv/o28Vi6EUwEX25KRlh9Q9kNYb8Ssll+v5fr0sPkxmaITd+h" +
			"0PuPXdxBbFxhRrdr7qEYRrhv4EMRmoc4j4AaGFLjR5Q17bAz2A9NC1O5eSxNirbph+X+EnMopKTQvCZW1QaUIYFQ4zlYwmxdQ6WB" +
			"UiFqXtVa2coyolVQUmpPjQsieKrQ/iuz+/QoBozwlVJVEEpJT5g3FOdgQXKmKs2NdMFw7pXRUhtufKBKOgpBEk1R7tmohXh2lXNt" +
			"iRJEEcecV97wAMClE9J7J4Kp0lzUWZxdKmYkDWCtDcyh/4qAvLC6eArcEicEw+dy1FGhTbBBOKV1HaxmgkkDgoKohbaaC2eErrSm" +
			"VqqKWVVVaHM7mmH35CMztlaVqJ2rrWJAGPW0rrWrwIPzTjqGiyiZBlmxwChnTFgViEUpzUPtygPuVz/uTSw3dF02S2CYIzNv/uXv" +
			"CehH0w1zxH3+47G8a7qkGOEh4kBn9oC9v2fAsFiXw9jvBzRf/rYzsYh90TZT/LE83K6f9E4SZ813D2Y/tCm0BjPiApabbm7bdTn1" +
			"8+iSAI586Me7FGPb3rR456cduLviGHkoGGE4eub6Oek/lr7vkqYmRFKtWSWkIFpzFI59XExoxjiXjPC0oFLiFqYdnLsm+X60fDit" +
			"0ORMt0yDVMKu75tumyw1sU399zh88uVwezh8Qfx/jp3VW+V/giH4Ov8TKbnM+f86+R/8Fo7UCMi6F1n7xMXWzJ3bHVkEgCmGJYbg" +
			"QMphSICz3tI/q+1hmsz2hRo9qR3NJ7J3vV9mPs+4WLg9rDKuhk8q8hvwn3Jycf6jDJvM/6vw386YAM4VdY+cTLVvaW/MsVqnypUy" +
			"Qe+wLq7LsV+675ZTXmJ13y40TmJ/4mnSZw5/nfzf+zep/4TWl+9/NWeZ/9dAUfyCh+/vQjNOsSgyH75R/p/fct+C/1jtL+s/Yfn7" +
			"zxdQ/+2r+g+da809PJ8AfoZ2gPHFESDX/a+Z/5+p/P93/b+8pkRUNPM/IyMjIyMjIyMjIyMjIyMj4//AP8FRk/8AKAAA",
		sourceSha:    "a699bc63e71a4c91e2ca7106698a1b8f282f80ea46b5f44c3a13c9505de0b442",
		manifestSha:  "13dcd59532f2dc12f55c9de6d4c5e4c7902a2e621cf75e8d3a13069ff4956d89",
		executionSha: "db12ed50f498179c096dcd8058c4735721b064ebcfd62d7f2147c97b447762ff",
		done:         9007199254740993,
	},
	{
		name: "present_wide_2",
		compressed: "H4sIAAAAAAAC/+1YS2/jNhD2ub9C0Nlp+ZJI+tJDsUAPvW2BAi2Cgo+hrUaWVInKZhH4v3coJ07iXaCXrt3F8oNhiuLMcETON0PJ" +
			"bKGLD9//NfXd6kuBIGohlhZx3tJKnq6P9ymhnK4KsroA5imaEadffZt4LN0IJoIvNyUjrL6h7IawXwnZLL/fy3XpYXJjM8Sm71Do" +
			"/ccu7iA2rjCj2zX3UAwj3DfwoQjNQ5xHQA0MqfEjypp22Bnsh6aFqdw8liZF2/TDcn+JORRSUmheE6tqA8qQQKjxHCxhtq6h0kCp" +
			"EDWvaq1sZRnRKigptafGBRE8VWj/jdl9ehQDRvhKqSoIpaQnzBuKc7AgOVOV5ka6YDj3ymipDTc+UCUdhSCJpij3YtRCPLnKubZE" +
			"CaKIY84rb3gA4NIJ6b0TwVRpLuoszi4VM5IGsNYG5tB/RUCeWV08BW6JE4LhcznqqNAm2CCc0roOVjPBpAFBQdRCW82FM0JXWlMr" +
			"VcWsqiq0uR3NsHv2kRlbq0rUztVWMSCMelrX2lXgwXknHcNFlEyDrFhglDMmrArEopTmoXblAferH/cmlhu6LpslMMyRmTef+XsG" +
			"+tF0wxxxn/94LO+aLilGeIg40Jk9YO/vGTAs1uUw9vsBzZe/7UwsYl+0zRR/LA+362e9J4mT5rsHsx/aFFqDGXEBy003t+26nPp5" +
			"dEkARz70412KsW1vWrzz0w7cXXGMPBSMMBw9c/2c9B9L33dJUzPGuWSEp1WTEvcpbVPs42Ll86Nz1yT3j8YPT4s0OdMtMyGbsOv7" +
			"ptsmS01sU/89Dj+5c7g9HP4v/H+JndW18j/BEHyb/4mUXOb8f5n8D34LR2oEZN2rrP3ExdbMndsdWQSAKYYleuBAymEY/Se9pX9S" +
			"28M0me0rNfqkdjSfyN71fpn5NONi4fawyrgYPqnIV+A/5efnP8qwyfy/CP/tjAngVFH3yMlU+Jb2xhyrdSpbKRP0Doviuhz7pftu" +
			"OeUlVvftQuMk9ieeJn3m8NfJ/72/Sv0ntD5//6s5y/y/BIriFzx8fxeacYpFkfnwjfL/9JZ7Df5jtT+v/4RVmf/Xr//2Tf2HzrXm" +
			"Hl5OAD9DO8D46giQ6/7XzP8vVP7/vf6TT77/iip//83IyMjIyMjIyMjIyMjIyMj4T/APo4Xn8QAoAAA=",
		sourceSha:    "e3fed3f66ea4c60e082f42176d24b908a8c22ecb9d09e6ee681bc69d1778a8fc",
		manifestSha:  "65bae9a44cf674bfc725557ac470d106c42e978c667c8b550664c81813e470be",
		executionSha: "59359413ac90cf1818aa1b6fa888815b1736fe77999361226acccd21160375cf",
		done:         9223372036854775807,
	},
	{
		name: "present_work_representable_wide_budget",
		compressed: "H4sIAAAAAAAC/+1YS2/jNhD2ub9C0Nlp+ZJI5tJDu0APRQ/dFgVaBAUfQ1uNLKkSlU0Q+L93KDtO4hbopetssfxgmKY0M3xovvko" +
			"mw108f7LP6a+W30sEEQtxNIizlta1dXT78N1SiivVgVZXQDzFM2Iw68+TzyWbgQTwZfXJSOsvqLsirCfCLlePr+W69LD5MZmiE3f" +
			"odH7hy5uITauMKPbNndQDCPcNfChCM19nEdAD0yp8QFtTTtsDfZD08JUXj+WJmXb9NVyfcm5ZKQry6R0UFMRCFfg66C88E4CE0Kb" +
			"oIkVdbA19VKADIJW1OpKM8OZ1Mph/Fdhd2kpBozwlVJVEEpJT5g3tCaWBcmZqjQ30gXDuVdGS2248YEq6SgESTRFu+egFuJpqpxr" +
			"S5QgijjmvPKGBwAunZDeOxFMlcaizuLoUjEjaQBrbWCu5pUiIM+iLjMFbokTgmkVHHU0LdgG4ZTWuGbNBJMGBAVRC201F84IXLum" +
			"VqqKWVVVGHMzmmH7NEdmbK0qUTtXW8WAMOppXWtXgQeHm+qYZUQyDbJigVHOmLAqEItWmofalXt8Xv24M7G8puuyWRLDHJh59Q9f" +
			"T8B5NN0wR3zOvz2Wt02XHCPcR7zRmR1g788ZMC3W5TD2uwHDl79sTSxiX7TNFL8u9zfrJ7+jxcnz3b3ZDW1KrcGMuIHldTe37bqc" +
			"+nl0yQDvfOjH25Rjm960eOWbLbjb4pB5aBhhOMzM9XPyfyx93yVPTYikWrNKSEG05mgc+7iE0IxxLhnhaUOlxEeYnuDcNWnuh8j7" +
			"4w5NznTLMEgl7Pq+6TYpUhPb1H+Pt49z2d/s958Q/59zZ/VW9Z9gCr6u/0RKLnP9v0z9B7+BAzUCsu5F1T5ysTVz57YHFgFgiWGJ" +
			"IXgj1TAkwMlv6Z/cdjBNZvPCjR7dDuET2bveLyOfRlwi3OxXGRfD3xT5LfhP2Nn5jzJsMv8vwn87YwFYFPFb8/CD6fqfJ+QvWZc/" +
			"zt2pe6aSAnVvh+xNKrm0V+ag60njUs3oHSrouhz7pftuOQ8m/vftQvhk9jueO31m+6fE/51/E/0ntD5//6s5y/y/BIriezx8fxGa" +
			"cYpFkfnwmfL/9Jb7FvxHtT/Xf8Ly/z8X1v/DG/VrVbevVB0615o7eNb176AdYHwh7FnN/8/8/0jy/+/6f/6bElHRzP+MjIyMjIyM" +
			"jIyMjIyMjIyM/wJ/AcQDJK4AKAAA",
		sourceSha:    "cb7afc944c8d2a3f4d807805ac40be75cce96a04bd4ff7855d589443cb286b9f",
		manifestSha:  "d5615cae37aee0a0c01fdaefb9baf7742b625f2747be8b604dc2e2c76b83157b",
		executionSha: "e08d14003996925ca29b6ad1694fe605c5bd411c92a8bd92475f2f401344799d",
		done:         9007199254740993,
		budget:       9007199254740994,
	},
	{
		name: "present_work_unrepresentable_budget_refuses",
		compressed: "H4sIAAAAAAAC/+1YS2/jNhD2ub9C0Nlp+RTJXHpoF+ih6KHbokCLoOBjaKuRJVWPbILA/71D2XESt0AvXWeL5QfDMqmZIUXONx9l" +
			"u4F2uv/yj7FrVx8LBFEJsVwR51cqK/n0+9BPCeVyVZDVBTCPkx1w+NXnicfSD2AnCOV1yQirrii7IuwnQq6Xz6/lugww+qHup7pr" +
			"0ej9QzttYap9YQe/re+g6Ae4q+FDEev7aR4APTClhge0tU2/tdiOdQNjef1Y2pRt41dL/5JzaKQ9c6aSRgvtuLNQRScBtDOaEtCK" +
			"Ry9YFRx2QRASuAmaB0ItEFkRYRzGfxV2lx7FghVBai2j0FoFwoKlFXEsKs60NNwqHy3nQVujjOU2RKqVpxAVMRTtnoM6mE5T5dw4" +
			"ogXRxDMfdLA8AnDlhQrBi2hlGot6fAirNLOKRnDOReYrLjUBdRZ1mSlwR7wQzOjoqafC2Oii8NoYXAjDBFMWBAVR4aMaLrwVRhpD" +
			"ndKSOS0lxtwMtt8+zZFZV2kpKu8rpxkQRgOtKuMlBPDBK1xtRhQzoCSLjHLGhNOROLQyPFa+3ON+dcPOTuU1XZf1khj2wMyrf/h6" +
			"As6jbvt5wn3+7bG8rdvkOMH9hDdauwNs/TkDpsW67Idu12P48petnYqpK5p6nL4u9zfrJ7+jxcnz3b3d9U1Krd4OuIDldTs3zboc" +
			"u3nwyQDvfOiG25Rjm8422PPNFvxtccg8NJygP8zMd3PyfyxD1yZPQ4iixjAplCDGcDSeumkJYRjjXDHC04IqhVuYdnBu6zT3Q+T9" +
			"cYVGb9tlGKQSNkNXt5sUqZ6a1H6Pt49z2d/s958Q/59zZ/VW9Z9gCr6u/0QprnL9v0z9h7CBAzUisu5F1T5ysbFz67cHFgFgiWGJ" +
			"IXgj1TAkwMlvaZ/cdjCOdvPCjR7dDuET2dsuLCOfRlwi3OxXGRfD3xT5LfhP2Nn5jzK8ZP5fhP9uxgKwKOK39uEH23Y/j8hfsi5/" +
			"nNtT81wlUfd2yN6kksv1yh50PWlcqhmdRwVdl0O3NN8t58HE/65ZCJ/MfsdzZ8hs/5T4vwtvov+EVufvfxVnmf+XQFF8j4fvL2I9" +
			"jFNRZD58pvw/veW+Bf9R7c/1n7D8/8+F9f/wRv1a1d0rVYfWN/YOnnX9O2h6GF4Ie1bz/zP/P5L8/7v+n/+mREia+Z+RkZGRkZGR" +
			"kZGRkZGRkZHxX+AvlCb7vQAoAAA=",
		sourceSha:   "9ea9fddd9ebdaff0b670eb51d2777de1b05cab6398f4b19c163444fa04c33d59",
		manifestSha: "9137428e67f7fa57801e14faa7071823ed753784111a31333eadaa55b6d1b60e",
		done:        9007199254740993,
		budget:      9007199254740993,
		refused:     true,
	},
	{
		name: "same_work_alias_and_empty_optional",
		compressed: "H4sIAAAAAAAC/+1YS2/jNhD2ub9C0Nnp8iWRzKWHYoEeetsCBVoEAR9DW40sqRKVzSLwf+9QdpxXgV66NhbLD4ZpUjPDITnfDGWz" +
			"gS4+/PjX1HerrwWCqIVYWsTbltb89PswTgll9aogqzNgnqIZcfrV94nH0o1gIvjyumSE1VeUXRH2GyHXy+ePcl16mNzYDLHpOxT6" +
			"9KWLW4iNK8zots09FMMI9w18LkLzEOcRUANDavyCsqYdtgb7oWlhKq8fS5OibfqwjC8xh0JKCs1rYlVtQBkSCDWegyXM1jVUGigV" +
			"ouZVrZWtLCNaBSWl9tS4IIKnCu2/MrtLSzFghK+UqoJQSnrCvKE4BwuSM1VpbqQLhnOvjJbacOMDVdJRCJJoinLPRi3Ek6uca0uU" +
			"IIo45rzyhgcALp2Q3jsRTJXmos7i7FIxI2kAa21gDv1XBOQbq4unwC1xQjBcl6OOCm2CDcIpretgNRNMGhAURC201Vw4I3SlNbVS" +
			"VcyqqkKbm9EM2ycfmbG1qkTtXG0VA8Kop3WtXQUenHfSMdxEyTTIigVGOWPCqkAsSmkealfu8bz6cWdieU3XZbMEhjkw8+pfvp6A" +
			"fjTdMEc85z8fy7umS4oRHiI+6MwOsPf3DBgW63IY+92A5svftyYWsS/aZoo/lfub9ZPeUeKk+fHB7IY2hdZgRtzA8rqb23ZdTv08" +
			"uiSATz73412KsU1vWhz5eQvurjhE3rrsB+huofMpzoNpJ0DdCMPBWdfPyeRj6fsuGdOESKo1q4QURGuO+rGPi1XNGOeSEZ72WEo8" +
			"1XSoc9ek5Rwm2x83bXKmSyvo49FBTDTLz6a7xfVtRpiSZ7GJbRr9hOJHd/c3+/25+P8cO6tL5X+CIfg6/xMpucz5/zz5H/wGDjwI" +
			"yLoXWfvIxdbMndsuLJoAMMWwRAd8kHIYRvtJb+mf1HYY3mbzQo0e1Q7mE9m73i8zn2ZcLNzsVxlnw7uKfAH+03f3P8qwyfw/C//t" +
			"jAngVFF3yMlU6Jb2yhyqdSpLKRP0Dovguhz7pftxueUlVvftQuMkdou3SZ85/G3yf+cvUv/xDfDt+1/NWeb/OVAUv+Ll+4fQjFMs" +
			"isyH75T/p7fcS/Afq/3b+k9Ylfl/+fpvX9V/6Fxr7uH5BvALtAOML64Aue5/y/z/SuX/v+s/eff/r6ho5n9GRkZGRkZGRkZGRkZG" +
			"RkbG/4F/AOTAJGQAKAAA",
		sourceSha:    "ba8b1d80e27d8b29afe218ae5d204a2584e5cbde47a0fc06acdf836730bccb01",
		manifestSha:  "5cf41da64e58ed4eacf68494974978c80b17ee815e28cde8b7417edfaecb9757",
		executionSha: "db12ed50f498179c096dcd8058c4735721b064ebcfd62d7f2147c97b447762ff",
		done:         9007199254740993,
	},
	{
		name: "same_work_changed_graph_seen",
		compressed: "H4sIAAAAAAAC/+1YS2/jNhD2ub9C0Nlp+RIfvvRQLNBDb1ugQIugoMihrUaWVInKZhH4v3coO07iLdBL19nF8oNhmuK8JM43Q9lu" +
			"oYsP3/819d3qc4EgpBDLiLgcaSWrp9/H65RQXq0KsroC5inaEd2vvk08lm4EG8GXm5IRJm8ouyHsV0I2y+f3cl16mNzYDLHpOxR6" +
			"/7GLO4iNK+zods09FMMI9w18KELzEOcRUANTavyIsrYddhbnoWlhKjePpU3ZNv2wXF9yDoW0EoZLUmtpQVsSCLWeQ01YLSVUBigV" +
			"QvJKGl1XNSNGB62U8dS6IIKnGu2/MrtPt2LBCl9pXQWhtfKEeUvRBwuKM10ZbpULlnOvrVHGcusD1cpRCIoYinLPRmuI51A5NzXR" +
			"gmjimPPaWx4AuHJCee9EsFXyRV2N3pVmVtEAdV0H5jB+TUBdWF0iBV4TJwTD+3LUUWFsqINw2hgZasMEUxYEBSGFqQ0XzgpTGUNr" +
			"pStW66pCm9vRDrunGNlyN8ZpRcAwLwingnoHFeHMUMYk8YJLkELKWuEjcFwaQZUOICorpSsPuF/9uLex3NB12SyJYY/MvPmXrydg" +
			"HE03zBH3+Y/H8q7pkmKEh4gLnd0Dzv6eAdNiXQ5jvx/QfPnbzsYi9kXbTPHH8nC7ftI7SZw13z3Y/dCm1BrsiA+w3HRz267LqZ9H" +
			"lwRw5UM/3qUc2/a2xSs/7cDdFcfMQ8EIwzEy189J/7H0fZc0DSGKGsMqoQQxhqNw7ONiwjDGuWKES42rCrcw7eDcNSn2o+XD6QlN" +
			"znaLG6QSTn3fdNtkqYltmr/H5VMsh9vD4Qvi/3PurN6q/hPGxOv6T5TiKtf/69R/8Fs4UiMg615U7RMXWzt3bndkEQCWGJMYggup" +
			"hiEBznrL/Ky2h2my2xdq9KR2NJ/I3vV+8Xz2uFi4PawyroZPOvIb8J9ycnH+owyHzP+r8L+esQCcO+oeOZl63zLe2GO3Tp0rVYLe" +
			"YV9cl2O/TN8tp7zE6r5daJzE/sTTpM8c/jr5v/dv0v8JlZfvf5KzzP9roCh+wcP3d6EZp1gUmQ/fKP/Pb7lvwX/s9pf9n7D8/88X" +
			"0P/rV/0fOtfae3g+AfwM7QDjiyNA7vtfM/8/U/v/7/5/+ZsSUdHM/4yMjIyMjIyMjIyMjIyMjIz/A/8Aeyar4wAoAAA=",
		sourceSha:    "69b00d798f808350a4f950fd5428e458bc7aff1cd43de0dcaf5d281bd13998c4",
		manifestSha:  "68e319bc7a2536e9b79c1b0f39974138679b99968eb56621f8bac372977324f6",
		executionSha: "db12ed50f498179c096dcd8058c4735721b064ebcfd62d7f2147c97b447762ff",
		done:         9007199254740993,
	},
}
