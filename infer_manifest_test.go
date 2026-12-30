//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// A synthetic SHA-256 for seed.
func testInferSha256(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

// A file of name, served from a synthetic host.
func testInferManifestFile(name string, byteCount int64) InferManifestFile {
	return InferManifestFile{
		Name:      name,
		Url:       "https://models.example/releases/" + name,
		ByteCount: byteCount,
		Sha256:    testInferSha256(name),
	}
}

// A file of the engine of name.
func testInferManifestEngineFile(name string, byteCount int64) *InferManifestEngineFile {
	return &InferManifestEngineFile{Name: name, ByteCount: byteCount, Sha256: testInferSha256(name)}
}

// A local model of model needing minMemoryGib, with one file for every platform and a GPU build for the phones.
func testInferManifestModel(model string, minMemoryGib int64, contextWindow int64) *InferManifestModel {
	return &InferManifestModel{
		Model:              model,
		Efforts:            []InferEffort{InferEffortOff},
		DefaultEffort:      InferEffortOff,
		ContextWindow:      contextWindow,
		MaxOutput:          contextWindow / 4,
		Tools:              true,
		StructuredOutput:   true,
		Modalities:         []InferModality{InferModalityText, InferModalityImage},
		License:            "Apache-2.0",
		MinMemoryByteCount: minMemoryGib * 1024 * 1024 * 1024,
		Accelerators:       []InferAccelerator{InferAcceleratorCpu, InferAcceleratorGpu},
		Files: []*InferManifestModelFile{
			{
				InferManifestFile: testInferManifestFile(model+".litertlm", minMemoryGib*512*1024*1024),
				IndexSha256:       testInferSha256(model + ".litertlm index"),
			},
			{
				InferManifestFile: testInferManifestFile(model+"-gpu.litertlm", minMemoryGib*480*1024*1024),
				IndexSha256:       testInferSha256(model + "-gpu.litertlm index"),
				Accelerator:       InferAcceleratorGpu,
				Platforms:         []string{"ios/arm64", "android/arm64"},
			},
		},
		DecodeRates: []*InferDecodeRate{
			{Device: "reference phone", Accelerator: InferAcceleratorGpu, TokensPerSecond: 52},
		},
	}
}

// A whole manifest, synthetic: §6.5's four Gemma 4 defaults, and engines pinned for every platform but windows/amd64.
func testInferManifest() *InferManifest {
	library := func(platform string) []*InferManifestEngineFile {
		return []*InferManifestEngineFile{testInferManifestEngineFile("libengine-"+strings.ReplaceAll(platform, "/", "-")+".bin", 40*1024*1024)}
	}
	return &InferManifest{
		Version: 1,
		Engines: []*InferManifestEngine{
			{
				Platform:  "darwin/arm64",
				Version:   "v0.19.1",
				Commit:    testInferSha256("the fork's commit")[:40],
				Gpu:       true,
				Libraries: library("darwin/arm64"),
				Dawn:      testInferManifestEngineFile("libdawn-darwin.bin", 10*1024*1024),
			},
			{Platform: "linux/amd64", Version: "v0.19.1", Libraries: library("linux/amd64")},
			{Platform: "linux/arm64", Version: "v0.19.0", Libraries: library("linux/arm64")},
			{Platform: "ios/arm64", Version: "v0.19.1"},
			{Platform: "android/arm64", Version: "v0.19.1"},
		},
		Models: []*InferManifestModel{
			testInferManifestModel("gemma-4-e2b", 4, 32*1024),
			testInferManifestModel("gemma-4-e4b", 8, 32*1024),
			testInferManifestModel("gemma-4-12b", 16, 128*1024),
			testInferManifestModel("gemma-4-26b-a4b", 32, 128*1024),
		},
	}
}

// The manifest's JSON.
func testInferManifestJson(t *testing.T, manifest *InferManifest) []byte {
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A whole manifest parses to what was written.
func TestInferManifestParses(t *testing.T) {
	settings := DefaultInferSettings()
	manifest, err := ParseInferManifest(testInferManifestJson(t, testInferManifest()), settings)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Engines) != 5 || len(manifest.Models) != 4 {
		t.Fatalf("%d engines, %d models", len(manifest.Engines), len(manifest.Models))
	}
	engine := manifest.Engine("darwin/arm64")
	if engine == nil || engine.Version != "v0.19.1" || engine.Dawn == nil || !engine.Gpu || len(engine.Commit) != 40 {
		t.Fatalf("darwin/arm64's engine read as %+v", engine)
	}
	if manifest.Engine("windows/amd64") != nil {
		t.Fatal("an engine the manifest does not pin")
	}
	model := manifest.Model("gemma-4-e4b")
	if model == nil || model.MinMemoryByteCount != 8*1024*1024*1024 || len(model.Files) != 2 ||
		model.Files[1].Accelerator != InferAcceleratorGpu || model.Files[0].Sha256 != testInferSha256("gemma-4-e4b.litertlm") {
		t.Fatalf("gemma-4-e4b read as %+v", model)
	}
	if manifest.Model("gemma-4-e4b-off") != nil {
		t.Fatal("a model found by its canonical name rather than its model part")
	}
}

// Each fault refuses the whole manifest: a file without a hash, an unknown platform or one with no engine build, and
// every other way an entry is not whole, as well as JSON that is not exactly one strict document.
func TestInferManifestRefuses(t *testing.T) {
	settings := DefaultInferSettings()
	cases := []struct {
		why    string
		change func(manifest *InferManifest)
	}{
		{why: "a file without a hash", change: func(m *InferManifest) { m.Models[0].Files[0].Sha256 = "" }},
		{why: "an engine file without a hash", change: func(m *InferManifest) { m.Engines[0].Libraries[0].Sha256 = "" }},
		{why: "Dawn without a hash", change: func(m *InferManifest) { m.Engines[0].Dawn.Sha256 = "" }},
		{why: "a hash in capitals", change: func(m *InferManifest) {
			m.Models[0].Files[0].Sha256 = strings.ToUpper(m.Models[0].Files[0].Sha256)
		}},
		{why: "a short hash", change: func(m *InferManifest) { m.Models[0].Files[0].Sha256 = m.Models[0].Files[0].Sha256[:62] }},
		{why: "an unknown platform", change: func(m *InferManifest) { m.Engines[1].Platform = "plan9/amd64" }},
		{why: "a system with no engine", change: func(m *InferManifest) { m.Engines[1].Platform = "freebsd/amd64" }},
		{why: "a file for an unknown platform", change: func(m *InferManifest) {
			m.Models[0].Files[1].Platforms = []string{"plan9/amd64"}
		}},
		{why: "a file for a system with no engine", change: func(m *InferManifest) {
			m.Models[0].Files[1].Platforms = []string{"freebsd/amd64"}
		}},
		{why: "less than nothing read for a token", change: func(m *InferManifest) { m.Models[0].DecodeByteCount = -1 }},
		{why: "a platform twice", change: func(m *InferManifest) { m.Engines[2].Platform = "linux/amd64" }},
		{why: "no engine version", change: func(m *InferManifest) { m.Engines[0].Version = "" }},
		{why: "a desktop engine with no library", change: func(m *InferManifest) { m.Engines[1].Libraries = nil }},
		{why: "an http url", change: func(m *InferManifest) {
			m.Models[0].Files[0].Url = "http://models.example/a.litertlm"
		}},
		{why: "a url with a user", change: func(m *InferManifest) {
			m.Models[0].Files[0].Url = "https://user:pass@models.example/a.litertlm"
		}},
		{why: "a url with no host", change: func(m *InferManifest) { m.Models[0].Files[0].Url = "https:///a.litertlm" }},
		{why: "a file name that is a path", change: func(m *InferManifest) { m.Models[0].Files[0].Name = "../a.litertlm" }},
		{why: "a hidden file name", change: func(m *InferManifest) { m.Models[0].Files[0].Name = ".a" }},
		{why: "an empty file", change: func(m *InferManifest) { m.Models[0].Files[0].ByteCount = 0 }},
		{why: "a file past the bound", change: func(m *InferManifest) {
			m.Models[0].Files[0].ByteCount = settings.ManifestFileMaxByteCount + 1
		}},
		{why: "a file name twice", change: func(m *InferManifest) { m.Models[0].Files[1].Name = m.Models[0].Files[0].Name }},
		{why: "a model twice", change: func(m *InferManifest) { m.Models[1].Model = m.Models[0].Model }},
		{why: "a model part in capitals", change: func(m *InferManifest) { m.Models[0].Model = "Gemma-4-E2B" }},
		{why: "a model part with a doubled hyphen", change: func(m *InferManifest) { m.Models[0].Model = "gemma--4" }},
		{why: "a model whose names pass the bound", change: func(m *InferManifest) {
			m.Models[0].Model = strings.Repeat("g", settings.NameMaxByteCount)
		}},
		{why: "no effort", change: func(m *InferManifest) { m.Models[0].Efforts = nil }},
		{why: "an unknown effort", change: func(m *InferManifest) { m.Models[0].Efforts = []InferEffort{"none"} }},
		{why: "an effort twice", change: func(m *InferManifest) {
			m.Models[0].Efforts = []InferEffort{InferEffortOff, InferEffortOff}
		}},
		{why: "a default effort not listed", change: func(m *InferManifest) { m.Models[0].DefaultEffort = InferEffortHigh }},
		{why: "no context window", change: func(m *InferManifest) { m.Models[0].ContextWindow = 0 }},
		{why: "an output past the window", change: func(m *InferManifest) {
			m.Models[0].MaxOutput = m.Models[0].ContextWindow + 1
		}},
		{why: "no text modality", change: func(m *InferManifest) { m.Models[0].Modalities = []InferModality{InferModalityImage} }},
		{why: "an unknown modality", change: func(m *InferManifest) {
			m.Models[0].Modalities = []InferModality{InferModalityText, "audio"}
		}},
		{why: "no license", change: func(m *InferManifest) { m.Models[0].License = "" }},
		{why: "no minimum memory", change: func(m *InferManifest) { m.Models[0].MinMemoryByteCount = 0 }},
		{why: "no accelerator", change: func(m *InferManifest) { m.Models[0].Accelerators = nil }},
		{why: "an unknown accelerator", change: func(m *InferManifest) {
			m.Models[0].Accelerators = []InferAccelerator{InferAcceleratorCpu, "tpu"}
		}},
		{why: "a file for an accelerator not listed", change: func(m *InferManifest) {
			m.Models[0].Accelerators = []InferAccelerator{InferAcceleratorCpu}
		}},
		{why: "no file", change: func(m *InferManifest) { m.Models[0].Files = nil }},
		{why: "an engine file whose name is a path", change: func(m *InferManifest) { m.Engines[0].Libraries[0].Name = "../libengine.bin" }},
		{why: "an engine file with no size", change: func(m *InferManifest) { m.Engines[0].Libraries[0].ByteCount = 0 }},
		{why: "an engine's files of one name", change: func(m *InferManifest) { m.Engines[0].Dawn.Name = m.Engines[0].Libraries[0].Name }},
		{why: "an engine built from a branch", change: func(m *InferManifest) { m.Engines[0].Commit = "main" }},
		{why: "a decode rate of zero", change: func(m *InferManifest) { m.Models[0].DecodeRates[0].TokensPerSecond = 0 }},
		{why: "a decode rate with no device", change: func(m *InferManifest) { m.Models[0].DecodeRates[0].Device = "" }},
		{why: "another version", change: func(m *InferManifest) { m.Version = 2 }},
		{why: "an empty engine entry", change: func(m *InferManifest) { m.Engines = append(m.Engines, nil) }},
		{why: "an empty model entry", change: func(m *InferManifest) { m.Models = append(m.Models, nil) }},
	}
	for _, c := range cases {
		manifest := testInferManifest()
		c.change(manifest)
		if _, err := ParseInferManifest(testInferManifestJson(t, manifest), settings); !errors.Is(err, ErrInferManifestInvalid) {
			t.Errorf("%s: %v", c.why, err)
		}
	}

	whole := string(testInferManifestJson(t, testInferManifest()))
	raws := []struct {
		why  string
		data string
	}{
		{why: "a member twice", data: `{"version":1,"version":1,"engines":[],"models":[]}`},
		{why: "a member twice in an entry", data: strings.Replace(whole, `"license":"Apache-2.0"`,
			`"license":"Apache-2.0","license":"MIT"`, 1)},
		{why: "an unknown member", data: `{"version":1,"engines":[],"models":[],"extra":true}`},
		{why: "an unknown member in an entry", data: strings.Replace(whole, `"license":"Apache-2.0"`,
			`"license":"Apache-2.0","weights":"open"`, 1)},
		{why: "an engine file with an address", data: strings.Replace(whole, `"libraries":[{`,
			`"libraries":[{"url":"https://releases.example/library",`, 1)},
		{why: "data after the document", data: whole + `{}`},
		{why: "two documents", data: whole + " " + whole},
		{why: "no document", data: ``},
		{why: "not an object", data: `[1]`},
		{why: "invalid utf-8", data: "{\"version\":1,\"engines\":[],\"models\":[],\"x\":\"\xff\"}"},
		{why: "a version as text", data: `{"version":"1","engines":[],"models":[]}`},
		{why: "a null model entry", data: `{"version":1,"engines":[],"models":[null]}`},
	}
	for _, c := range raws {
		if _, err := ParseInferManifest([]byte(c.data), settings); !errors.Is(err, ErrInferManifestInvalid) {
			t.Errorf("%s: %v", c.why, err)
		}
	}

	small := DefaultInferSettings()
	small.ManifestMaxByteCount = len(whole) - 1
	if _, err := ParseInferManifest([]byte(whole), small); !errors.Is(err, ErrInferManifestInvalid) {
		t.Errorf("a manifest past its bound: %v", err)
	}
	small.ManifestMaxByteCount = len(whole)
	if _, err := ParseInferManifest([]byte(whole), small); err != nil {
		t.Errorf("a manifest at its bound: %v", err)
	}
}

// This build's own manifest: an engine for every platform that has one, each desktop's library beside ur-engine,
// and Gemma 4 E2B and E4B, which every device of their memory is offered and a smaller one is not.
func TestInferReleaseManifestOffersItsModels(t *testing.T) {
	settings := DefaultInferSettings()
	manifest, err := InferReleaseManifest(settings)
	if err != nil {
		t.Fatal(err)
	}
	// on, since this release holds all of Sidecar (decision 1465): the signed list's support line opens support
	if !manifest.Support {
		t.Error("the release's support switch is off")
	}
	for _, platform := range slices.Concat(inferDesktopPlatforms, inferPhonePlatforms) {
		engine := manifest.Engine(platform)
		if engine == nil {
			t.Errorf("no engine for %s", platform)
			continue
		}
		if held := len(engine.Libraries) != 0; held != slices.Contains(inferDesktopPlatforms, platform) {
			t.Errorf("%s's engine has %d libraries beside ur-engine", platform, len(engine.Libraries))
		}
		// Google's own builds as this file pins them compute on the processor alone
		if engine.Gpu && engine.Commit == "" {
			t.Errorf("%s's engine is Google's own and computes on the graphics chip", platform)
		}
	}
	models := []string{}
	for _, model := range manifest.Models {
		models = append(models, model.Model)
		if model.License != "Apache-2.0" || !slices.Equal(model.Modalities, []InferModality{InferModalityText}) {
			t.Errorf("%s under %s reads %v", model.Model, model.License, model.Modalities)
		}
	}
	if !slices.Equal(models, []string{"gemma-4-e2b", "gemma-4-e4b"}) {
		t.Fatalf("the release offers %v", models)
	}
	for _, c := range []struct {
		platform string
		class    InferDeviceClass
		gib      float64
		want     string
		offered  int
	}{
		{platform: "android/arm64", class: InferDeviceClassPhone, gib: 11, want: "local-gemma-4-e2b-off", offered: 1},
		{platform: "ios/arm64", class: InferDeviceClassPhone, gib: 5.5, want: "local-gemma-4-e2b-off", offered: 1},
		{platform: "android/arm64", class: InferDeviceClassPhone, gib: 3.6},
		{platform: "linux/amd64", class: InferDeviceClassDesktop, gib: 7.6, want: "local-gemma-4-e2b-off", offered: 1},
		{platform: "linux/amd64", class: InferDeviceClassDesktop, gib: 62, want: "local-gemma-4-e4b-off", offered: 2},
		{platform: "linux/arm64", class: InferDeviceClassDesktop, gib: 3.7},
		{platform: "windows/amd64", class: InferDeviceClassLaptop, gib: 15.4, want: "local-gemma-4-e4b-off", offered: 2},
		{platform: "darwin/arm64", class: InferDeviceClassLaptop, gib: 16, want: "local-gemma-4-e4b-off", offered: 2},
		{platform: "darwin/amd64", class: InferDeviceClassDesktop, gib: 8, want: "local-gemma-4-e2b-off", offered: 1},
		{platform: "darwin/amd64", class: InferDeviceClassDesktop, gib: 32, want: "local-gemma-4-e4b-off", offered: 2},
		{platform: "windows/arm64", class: InferDeviceClassDesktop, gib: 15.4, want: "local-gemma-4-e4b-off", offered: 2},
		{platform: "windows/arm64", class: InferDeviceClassDesktop, gib: 3.6},
		{platform: "freebsd/amd64", class: InferDeviceClassDesktop, gib: 32},
	} {
		device := testInferDevice(c.platform, c.class, 0, false)
		device.MemoryByteCount = int64(c.gib * inferGibByteCount)
		catalog := testInferLocalCatalog(t, manifest, device)
		if name, _ := catalog.Recommended(); name != c.want {
			t.Errorf("%s with %.1f GiB is recommended %q, not %q", c.platform, c.gib, name, c.want)
		}
		offered := 0
		for _, entry := range catalog.Entries() {
			if entry.Unavailable == "" {
				offered += 1
			}
			for _, rate := range entry.Local.DecodeRates {
				if rate.Accelerator != InferAcceleratorCpu {
					t.Errorf("%s without a GPU is promised the speed of a %s", c.platform, rate.Device)
				}
			}
		}
		if offered != c.offered {
			t.Errorf("%s with %.1f GiB is offered %d models, not %d", c.platform, c.gib, offered, c.offered)
		}
	}
}

// The build carries the index of every model file its manifest lists, and no other, each the one the manifest pins, in
// the api's chunks; so a download needs nothing of the api's.
func TestInferReleaseManifestPinsItsIndexes(t *testing.T) {
	settings := DefaultInferSettings()
	manifest, err := InferReleaseManifest(settings)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	for _, model := range manifest.Models {
		for _, file := range model.Files {
			want[file.Sha256+".json"] = true
			index, err := ParseInferModelIndex(inferReleaseModelIndex(file.Sha256), file, settings)
			if err != nil {
				t.Errorf("%s's index: %v", file.Name, err)
				continue
			}
			if index.ChunkByteCount() != settings.ModelChunkByteCount {
				t.Errorf("%s's chunks are %d bytes, not the api's %d", file.Name, index.ChunkByteCount(), settings.ModelChunkByteCount)
			}
			if !strings.HasPrefix(file.Url, "https://huggingface.co/litert-community/") || !strings.Contains(file.Url, "/resolve/") || strings.Contains(file.Url, "/main/") {
				t.Errorf("%s comes from %s, which names no commit", file.Name, file.Url)
			}
		}
	}
	entries, err := inferManifestIndexes.ReadDir("infer_manifest_index")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !want[entry.Name()] {
			t.Errorf("the index %s is of no file the manifest lists", entry.Name())
		}
	}
	if len(entries) != len(want) {
		t.Errorf("the build carries %d indexes for %d files", len(entries), len(want))
	}
}

// Every model file carries its chunk index's pin, a lowercase hex SHA-256 (CO-49): one without it, or with a malformed
// one, is refused, as is an engine file given one, which the format has no member for; and one SHA-256 is one file, so
// a manifest naming it under two index pins or two sizes, or one index pin for two files, is refused, while the same
// file listed twice alike parses.
func TestInferManifestRequiresIndexOnModelFiles(t *testing.T) {
	settings := DefaultInferSettings()
	cases := []struct {
		why    string
		change func(manifest *InferManifest)
	}{
		{why: "a model file without an index pin", change: func(m *InferManifest) { m.Models[0].Files[0].IndexSha256 = "" }},
		{why: "a GPU build without an index pin", change: func(m *InferManifest) { m.Models[1].Files[1].IndexSha256 = "" }},
		{why: "an index pin in capitals", change: func(m *InferManifest) {
			m.Models[0].Files[0].IndexSha256 = strings.ToUpper(m.Models[0].Files[0].IndexSha256)
		}},
		{why: "a short index pin", change: func(m *InferManifest) {
			m.Models[0].Files[0].IndexSha256 = m.Models[0].Files[0].IndexSha256[:62]
		}},
		{why: "an index pin that is no hex", change: func(m *InferManifest) {
			m.Models[0].Files[0].IndexSha256 = strings.Repeat("z", 64)
		}},
		{why: "one SHA-256 under two index pins", change: func(m *InferManifest) {
			m.Models[1].Files[0].Sha256 = m.Models[0].Files[0].Sha256
			m.Models[1].Files[0].ByteCount = m.Models[0].Files[0].ByteCount
		}},
		{why: "one SHA-256 under two sizes", change: func(m *InferManifest) {
			m.Models[1].Files[0].Sha256 = m.Models[0].Files[0].Sha256
			m.Models[1].Files[0].IndexSha256 = m.Models[0].Files[0].IndexSha256
		}},
		{why: "one index pin for two files", change: func(m *InferManifest) {
			m.Models[1].Files[0].IndexSha256 = m.Models[0].Files[0].IndexSha256
		}},
	}
	for _, c := range cases {
		manifest := testInferManifest()
		c.change(manifest)
		if _, err := ParseInferManifest(testInferManifestJson(t, manifest), settings); !errors.Is(err, ErrInferManifestInvalid) {
			t.Errorf("%s: %v", c.why, err)
		}
	}

	// an engine file's index_sha256 is a member the format does not know
	whole := string(testInferManifestJson(t, testInferManifest()))
	library := `"name":"libengine-darwin-arm64.bin"`
	if !strings.Contains(whole, library) {
		t.Fatalf("the test manifest names no %s", library)
	}
	for _, data := range []string{
		strings.Replace(whole, library, library+`,"index_sha256":"`+testInferSha256("library index")+`"`, 1),
		strings.Replace(whole, `"name":"libdawn-darwin.bin"`, `"name":"libdawn-darwin.bin","index_sha256":"`+testInferSha256("dawn index")+`"`, 1),
	} {
		if _, err := ParseInferManifest([]byte(data), settings); !errors.Is(err, ErrInferManifestInvalid) {
			t.Errorf("an engine file with an index pin: %v", err)
		}
	}

	// the same file in two entries, alike in every pin, is one file
	shared := testInferManifest()
	copied := *shared.Models[0].Files[0]
	copied.Name = "shared.litertlm"
	shared.Models[1].Files[0] = &copied
	parsed, err := ParseInferManifest(testInferManifestJson(t, shared), settings)
	if err != nil {
		t.Fatalf("one file listed twice alike: %v", err)
	}
	if got := parsed.Model("gemma-4-e4b").Files[0].IndexSha256; got != shared.Models[0].Files[0].IndexSha256 {
		t.Fatalf("the index pin read as %s", got)
	}
}

// The format with no entry parses, and a build that carried it would list, recommend and pull nothing local, and say why.
func TestInferManifestWithNoEntry(t *testing.T) {
	settings := DefaultInferSettings()
	manifest, err := ParseInferManifest([]byte(`{"version":1,"engines":[],"models":[]}`), settings)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Version != inferManifestVersion || len(manifest.Engines) != 0 || len(manifest.Models) != 0 {
		t.Fatalf("an empty manifest read as %+v", manifest)
	}
	catalog := testInferLocalCatalog(t, manifest, testInferDevice("darwin/arm64", InferDeviceClassDesktop, 64, true))
	if len(catalog.Entries()) != 0 || catalog.LocalUnavailable() == "" {
		t.Fatalf("a catalog of no entry: %d entries, local unavailable %q", len(catalog.Entries()), catalog.LocalUnavailable())
	}
	if name, entry := catalog.Recommended(); name != "" || entry != nil {
		t.Fatalf("a catalog of no entry recommends %s", name)
	}
}
