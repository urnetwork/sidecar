//go:build !ios_extension && !sidecar_http

// The release manifest (DESIGN-COMPUTE §6.3, §6.5): infer_manifest.json, embedded in each build of ur and the sdk and
// so signed with the release it ships in (DESIGN §4.10's SHA256SUMS). It names every local model the build offers,
// with its files' URLs, sizes and SHA-256s, and, per platform, the LiteRT-LM version the build pins (Q-INFER-2): on
// the desktops, where the ur-engine helper loads it, the engine's libraries, its GPU plugins and, where the version
// needs it, Dawn's WebGPU library (#4611), each with its SHA-256; on the phones, whose apps bundle the engine, the
// version alone.
//
// Each model file also carries its chunk index's SHA-256, index_sha256 (CO-49; infer_model_index.go): every platform
// downloads a model file from the api in chunks, each checked against that index before it is written (INFER-M11-11),
// so the pins, not the api or a cache between, are what a device trusts for a byte. A model file's url says where its
// publisher keeps it, the Hugging Face address at the pinned commit, and no device ever asks it (owner, 1278); the
// api's address is built from the file's SHA-256. The engine's files carry no index: they are whole
// files from LiteRT-LM's release, each checked against its SHA-256 before it is moved into place and again before
// load (INFER-M11-06, §6.5's desktop row), and the helper loads no library off its pin (INFER-M11-04). One SHA-256 is
// one file, so the manifest names it under one size and one index pin.
//
// Its entries are the release pipeline's, read at release time from LiteRT-LM's release and Hugging Face's
// litert-community (External). A source build carries the format and no entry, so it lists, recommends and pulls
// nothing local.
//
// The file is a format, so its parse is strict: one JSON value in at most the settings' ManifestMaxByteCount, no
// member twice and none unknown, this version, and every entry whole: a hash on every file, an index pin on every
// model file and none on an engine file, an https URL, a known platform on every engine and no platform or model
// twice. A platform the design names no engine for is refused. A refusal names the first fault it met and never the
// document's bytes.
//
// LiteRT-LM's release holds the C library of macOS on Intel only in the framework for Swift, CLiteRTLM_mac.xcframework,
// whose one file serves both kinds of Mac. So darwin/amd64 pins that file, the one both Mac apps carry, under the
// publisher's name; every other desktop pins its own library in the C API's zip.
//
// A parsed manifest is read only, so safe for concurrent use.

package sidecar

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// This build's manifest: the engine and the models each release offers, whose every file is pinned here (§6.5).
//
//go:embed infer_manifest.json
var inferManifestJson []byte

// The chunk index of each model file the manifest lists, named <SHA-256 of the file>.json, so a model's download starts
// without asking the api for one. A manifest that lists another model file needs its index here too, which
// TestInferReleaseManifestPinsItsIndexes checks.
//
//go:embed infer_manifest_index
var inferManifestIndexes embed.FS

// The index this build carries for the model file of SHA-256 fileSha256, unchecked, or nil for none.
func inferReleaseModelIndex(fileSha256 string) []byte {
	data, err := inferManifestIndexes.ReadFile("infer_manifest_index/" + fileSha256 + ".json")
	if err != nil {
		// the check's own files (safety_manifest.go)
		data, err = safetyManifestIndexes.ReadFile("safety_manifest_index/" + fileSha256 + ".json")
	}
	if err != nil {
		return nil
	}
	return data
}

// The source-build test fixture's manifest. Only the test-hooks build has a setter.
var inferReleaseManifestForTest atomic.Pointer[[]byte]

// The format's version, which the file's version member carries.
const inferManifestVersion = 1

// The platforms a manifest may name, as GOOS/GOARCH: the desktops whose ur runs the ur-engine helper, whose engine
// entries list its files (§6.5), and the phones, whose apps bundle the engine, whose entries pin its version alone.
// The macOS apps read their own platform's version and bundle their own copy. Any other platform gets remote models only.
var (
	inferDesktopPlatforms = []string{"darwin/amd64", "darwin/arm64", "linux/amd64", "linux/arm64", "windows/amd64", "windows/arm64"}
	// android/amd64 is a Chromebook or an emulator
	inferPhonePlatforms = []string{"ios/arm64", "android/arm64", "android/amd64"}
)

// The page Worker's platform, for which no manifest pins an engine.
const inferBrowserPlatform = "js/wasm"

// What the picker says of a local model in ur.io's page (§40.16).
const inferBrowserUnavailable = "Runs on your computers, not in a browser tab"

// What runs a local model, as the manifest and a device's capabilities name it.
type InferAccelerator string

const (
	InferAcceleratorCpu InferAccelerator = "cpu"
	InferAcceleratorGpu InferAccelerator = "gpu"
	InferAcceleratorNpu InferAccelerator = "npu"
)

var inferAccelerators = []InferAccelerator{InferAcceleratorCpu, InferAcceleratorGpu, InferAcceleratorNpu}

// What a model takes in (§6.3).
type InferModality string

const (
	InferModalityText  InferModality = "text"
	InferModalityImage InferModality = "image"
)

var inferModalities = []InferModality{InferModalityText, InferModalityImage}

// A file's name in the state directory: a letter or digit first, then letters, digits, ".", "_" and "-", so no name
// is a path, hidden, "." or "..".
var inferManifestFileNamePattern = &lazyRegexp{expression: `^[A-Za-z0-9][A-Za-z0-9._-]*$`}

// A SHA-256, in lowercase hex.
var inferManifestSha256Pattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^[0-9a-f]{64}$`)
})

// A pinned engine version: LiteRT-LM's, such as v0.19.1.
var inferManifestEngineVersionPattern = &lazyRegexp{expression: `^v?[0-9]+(\.[0-9]+){1,3}([-+][0-9A-Za-z.]+)?$`}

// A manifest that does not parse, or an entry in it that is not whole. The message names the first fault, and never
// repeats the document's bytes.
var ErrInferManifestInvalid = errors.New("release manifest refused")

// infer_manifest.json's content.
type InferManifest struct {
	// SHA-256 of the release's projections.json, absent until projections ship.
	ProjectionsSha256 string `json:"projections_sha256,omitempty"`
	// The format's version, 1.
	Version int `json:"version"`
	// Only a release explicitly enabling the support service exposes the skill.
	Support bool `json:"support"`
	// The engine each platform pins, one entry a platform.
	Engines []*InferManifestEngine `json:"engines"`
	// The local models the release offers, one entry a model.
	Models []*InferManifestModel `json:"models"`
}

// A release switch requires its exact spelling. The standard decoder accepts
// case aliases and null for a bool, neither of which declares this switch.
func (self *InferManifest) UnmarshalJSON(data []byte) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return err
	}
	for name, raw := range members {
		if strings.EqualFold(name, "support") && (name != "support" || (string(raw) != "true" && string(raw) != "false")) {
			return inferManifestFault("support must be a boolean with its exact name")
		}
	}
	type release InferManifest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode((*release)(self))
}

// The LiteRT-LM build one platform pins (§6.5, Q-INFER-2).
type InferManifestEngine struct {
	// GOOS/GOARCH: a desktop's or a phone's.
	Platform string `json:"platform"`
	// LiteRT-LM's version, pinned for this platform alone, so a release that breaks one platform keeps the last good
	// one there (Q-INFER-2).
	Version string `json:"version"`
	// Whether the library ends its process on an x86-64 processor without AVX, as LiteRT-LM's for Linux does; a model
	// is not offered on one.
	NeedsAvx bool `json:"needs_avx,omitempty"`
	// The engine's C library, which the helper loads with purego; at least one on a desktop, none on a phone.
	Libraries []*InferManifestFile `json:"libraries"`
	// The closed GPU plugins, if any.
	GpuPlugins []*InferManifestFile `json:"gpu_plugins"`
	// Dawn's WebGPU library, where the version needs it even for CPU or Metal (#4611).
	Dawn *InferManifestFile `json:"dawn,omitempty"`
}

// One file a device downloads and checks before it opens it.
type InferManifestFile struct {
	// Its name: an engine file's in the state directory; a model file's download keeps the file under its SHA-256
	// (InferModelDownload), so there the name only labels it.
	Name string `json:"name"`
	// Where it comes from, https only: an engine file is fetched from here, LiteRT-LM's release; a model file's is its
	// publisher's address at the pinned commit, which says its origin and which no device asks, the api's address being
	// built from the SHA-256. The pins, not the host, are what the device trusts.
	Url string `json:"url"`
	// Its size in bytes, which bounds the download (INFER-M11-06, INFER-M11-11).
	ByteCount int64 `json:"byte_count"`
	// Its SHA-256, in lowercase hex.
	Sha256 string `json:"sha256"`
	// An engine file alone: where the file lies in a zip at Url, absent where Url is the file itself.
	Deflated *InferManifestDeflated `json:"deflated,omitempty"`
}

// A file inside a zip, which LiteRT-LM's release gives its C library in alone: the raw deflate stream the zip holds it as,
// taken by a Range request, so a device fetches its own platform's library and none of the others'. The file's size and
// SHA-256 are those of the bytes it inflates to, which are checked as any file's are.
type InferManifestDeflated struct {
	// Where the stream starts in the zip, in bytes, past the member's local header.
	Offset int64 `json:"offset"`
	// The stream's length, in bytes.
	ByteCount int64 `json:"byte_count"`
	// The zip's own size, in bytes, which the answer to the Range request must name.
	ArchiveByteCount int64 `json:"archive_byte_count"`
}

// One file of a local model: a build for one accelerator, or every, on some platforms, or every.
type InferManifestModelFile struct {
	InferManifestFile
	// Its chunk index's SHA-256, in lowercase hex: the pin ParseInferModelIndex holds the index to, so each chunk the
	// download takes is checked against an index the signed release vouches for (CO-49). Required; an engine file has
	// no such member, and a manifest giving one an index_sha256 is refused as naming an unknown member.
	IndexSha256 string `json:"index_sha256"`
	// The accelerator the build is for, one of its model's; empty for any, such as one file every accelerator loads.
	Accelerator InferAccelerator `json:"accelerator,omitempty"`
	// The platforms it is for; empty for every platform.
	Platforms []string `json:"platforms,omitempty"`
}

// Whether the file serves platform.
func (self *InferManifestModelFile) servesPlatform(platform string) bool {
	return len(self.Platforms) == 0 || slices.Contains(self.Platforms, platform)
}

// A decode rate measured on a reference device (§6.5's table).
type InferDecodeRate struct {
	// The reference device, as the release measured it.
	Device string `json:"device"`
	// What it ran on.
	Accelerator InferAccelerator `json:"accelerator"`
	// Decoded tokens a second.
	TokensPerSecond float64 `json:"tokens_per_second"`
}

// One local model the release offers, named local-<model>-<effort> (§6.3), its catalog fields beside its files.
type InferManifestModel struct {
	// The maker's model line (§49.9), shared across deployments of the same weights. Unknown on older pins.
	Family string `json:"family,omitempty"`

	// The model part: [a-z0-9.-], such as gemma-4-e4b.
	Model string `json:"model"`
	// The efforts it takes, off alone if it has no reasoning (§6.3).
	Efforts []InferEffort `json:"efforts"`
	// The effort an alias without one runs at (Q-INFER-5), one of Efforts.
	DefaultEffort InferEffort `json:"default_effort"`
	// Its context window, in tokens.
	ContextWindow int64 `json:"context_window"`
	// The most tokens one answer may hold, at most the window.
	MaxOutput int64 `json:"max_output"`
	// Whether it calls tools; a small model's tool use is weaker, and the catalog says so (§6.5).
	Tools bool `json:"tools"`
	// The Harness bench's strength for this model (§42.6). Omitted until measured.
	HarnessStrength HarnessStrength `json:"harness,omitempty"`
	// A local model starts strong. A measurement can select either strength.
	Measured   bool   `json:"measured,omitempty"`
	MeasuredOn string `json:"measured_on,omitempty"`
	// The bench measurements for this exact model pin (§42.9).
	HarnessSettings *HarnessModelSettings `json:"harness_settings,omitempty"`
	// Measured amplifier settings travel with the signed row.
	Amplifiers InferAmplifiers `json:"amplifiers,omitzero"`
	// Whether it gives structured output, LiteRT-LM's LLGuidance mode (§6.5).
	StructuredOutput bool `json:"structured_output"`
	// What it takes in: text, and image where it reads images.
	Modalities []InferModality `json:"modalities"`
	// Its weights' license, as an SPDX id where there is one, such as Apache-2.0.
	License string `json:"license"`
	// The least memory a device needs to run it, in bytes, as the device is sold (InferSettings.DeviceMemoryHeldFraction).
	MinMemoryByteCount int64 `json:"min_memory_byte_count"`
	// How much of its weights the engine reads for each token it writes, in bytes: the length of the file's
	// tf_lite_prefill_decode section, without the tables of which a token takes one row and what reads images and sound.
	// A device that can't read this much memory often enough a second is too slow for the model (infer_engine_speed.go).
	// Absent asks nothing of a device's speed.
	DecodeByteCount int64 `json:"decode_byte_count,omitempty"`
	// What it runs on.
	Accelerators []InferAccelerator `json:"accelerators"`
	// Its files, at least one.
	Files []*InferManifestModelFile `json:"files"`
	// The chat template that the engine writes its conversations by (infer_engine_template.go), in place of the one in its
	// file; absent leaves the file's.
	Template *InferManifestTemplate `json:"template,omitempty"`
	// The tokens and marks that mean something to the model in a conversation, such as </tool_response>. Each is broken in
	// every text that the model is sent (infer_engine_defuse.go).
	ControlTokens []string `json:"control_tokens,omitempty"`
	// Decode rates measured on reference devices.
	DecodeRates []*InferDecodeRate `json:"decode_rates"`
}

// Reads a model for the release and its draft tooling. Match all strength fields by exact spelling.
func (self *InferManifestModel) UnmarshalJSON(data []byte) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return err
	}
	for name := range members {
		if name != "family" && strings.EqualFold(name, "family") {
			return inferManifestFault("the model family member must be named family")
		}
		for _, field := range []string{"harness", "measured", "measured_on", "harness_settings"} {
			if name != field && strings.EqualFold(name, field) {
				return inferManifestFault("the model's harness strength member must be named %s", field)
			}
		}
	}

	type model InferManifestModel
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode((*model)(self))
}

// This build's manifest, parsed from the copy embedded in it.
func InferReleaseManifest(settings *InferSettings) (*InferManifest, error) {
	data := inferManifestJson
	if fixture := inferReleaseManifestForTest.Load(); fixture != nil {
		data = *fixture
	}
	return ParseInferManifest(data, settings)
}

// The manifest data holds, refused with ErrInferManifestInvalid unless it is one JSON value of at most the settings'
// ManifestMaxByteCount, with no member twice or unknown, of this version, every entry whole (see the file's comment).
func ParseInferManifest(data []byte, settings *InferSettings) (*InferManifest, error) {
	if settings.ManifestMaxByteCount < len(data) {
		return nil, fmt.Errorf("%w: longer than %d bytes", ErrInferManifestInvalid, settings.ManifestMaxByteCount)
	}
	// RFC 8785's reading refuses a member twice, invalid UTF-8 and anything after the one value, which the decoder
	// below would pass
	if _, err := CanonicalJson(data); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInferManifestInvalid, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	manifest := &InferManifest{}
	if err := decoder.Decode(manifest); err != nil {
		return nil, fmt.Errorf("%w: does not decode", ErrInferManifestInvalid)
	}
	if err := manifest.validate(settings); err != nil {
		return nil, err
	}
	return manifest, nil
}

// The engine entry for platform, or nil where the manifest pins none.
func (self *InferManifest) Engine(platform string) *InferManifestEngine {
	for _, engine := range self.Engines {
		if engine.Platform == platform {
			return engine
		}
	}
	return nil
}

// The local model whose model part is model, or nil.
func (self *InferManifest) Model(model string) *InferManifestModel {
	for _, m := range self.Models {
		if m.Model == model {
			return m
		}
	}
	return nil
}

// A manifest fault, wrapping ErrInferManifestInvalid.
func inferManifestFault(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInferManifestInvalid, fmt.Sprintf(format, a...))
}

// Nil when the manifest is whole, else its first fault.
func (self *InferManifest) validate(settings *InferSettings) error {
	if self.ProjectionsSha256 != "" && !computePolicyHex(self.ProjectionsSha256, 32) {
		return inferManifestFault("invalid projections pin")
	}
	if self.Version != inferManifestVersion {
		return inferManifestFault("version %d, not %d", self.Version, inferManifestVersion)
	}
	platforms := map[string]bool{}
	for _, engine := range self.Engines {
		if engine == nil {
			return inferManifestFault("an empty engine entry")
		}
		if err := engine.validate(settings); err != nil {
			return err
		}
		if platforms[engine.Platform] {
			return inferManifestFault("the platform %s twice", engine.Platform)
		}
		platforms[engine.Platform] = true
	}
	models := map[string]bool{}
	// one SHA-256 is one file, whichever entries list it: one size and one index pin; and one index is one file's
	sha256Files := map[string]*InferManifestModelFile{}
	indexSha256FileSha256s := map[string]string{}
	for _, model := range self.Models {
		if model == nil {
			return inferManifestFault("an empty model entry")
		}
		if err := model.validate(settings); err != nil {
			return err
		}
		// one model part, one entry: no device accepts two entries of one name (§6.3)
		if models[model.Model] {
			return inferManifestFault("the model %s twice", model.Model)
		}
		models[model.Model] = true
		for _, file := range model.Files {
			if other, ok := sha256Files[file.Sha256]; ok {
				if other.IndexSha256 != file.IndexSha256 {
					return inferManifestFault("the SHA-256 of %s under two index pins", file.Name)
				}
				if other.ByteCount != file.ByteCount {
					return inferManifestFault("the SHA-256 of %s under two sizes", file.Name)
				}
			}
			sha256Files[file.Sha256] = file
			if fileSha256, ok := indexSha256FileSha256s[file.IndexSha256]; ok && fileSha256 != file.Sha256 {
				return inferManifestFault("the index pin of %s for two files", file.Name)
			}
			indexSha256FileSha256s[file.IndexSha256] = file.Sha256
		}
	}
	return nil
}

// Nil when platform is one an entry may name, else why not.
func inferManifestPlatformFault(platform string) string {
	if slices.Contains(inferDesktopPlatforms, platform) || slices.Contains(inferPhonePlatforms, platform) {
		return ""
	}
	return "a platform with no engine build"
}

// Nil when the engine entry is whole.
func (self *InferManifestEngine) validate(settings *InferSettings) error {
	if fault := inferManifestPlatformFault(self.Platform); fault != "" {
		return inferManifestFault("an engine for %s", fault)
	}
	if !inferManifestEngineVersionPattern.MatchString(self.Version) {
		return inferManifestFault("the engine for %s pins no version", self.Platform)
	}
	if slices.Contains(inferDesktopPlatforms, self.Platform) && len(self.Libraries) == 0 {
		return inferManifestFault("the engine for %s lists no library", self.Platform)
	}
	files := slices.Concat(self.Libraries, self.GpuPlugins)
	if self.Dawn != nil {
		files = append(files, self.Dawn)
	}
	names := map[string]bool{}
	for _, file := range files {
		if file == nil {
			return inferManifestFault("the engine for %s lists an empty file", self.Platform)
		}
		if fault := file.fault(settings); fault != "" {
			return inferManifestFault("the engine for %s lists %s", self.Platform, fault)
		}
		if names[file.Name] {
			return inferManifestFault("the engine for %s lists the file %s twice", self.Platform, file.Name)
		}
		names[file.Name] = true
	}
	return nil
}

// Empty when the file is whole, else what it lacks.
func (self *InferManifestFile) fault(settings *InferSettings) string {
	if !inferManifestFileNamePattern.MatchString(self.Name) {
		return "a file whose name is not a plain file name"
	}
	location, err := url.Parse(self.Url)
	if err != nil || location.Scheme != "https" || location.Host == "" || location.User != nil || location.Fragment != "" {
		return "the file " + self.Name + " with no https URL"
	}
	if self.ByteCount <= 0 || settings.ManifestFileMaxByteCount < self.ByteCount {
		return fmt.Sprintf("the file %s with a size outside 1 to %d bytes", self.Name, settings.ManifestFileMaxByteCount)
	}
	if !inferManifestSha256Pattern().MatchString(self.Sha256) {
		return "the file " + self.Name + " with no SHA-256"
	}
	if self.Deflated != nil {
		if self.Deflated.Offset < 0 || self.Deflated.ByteCount <= 0 || settings.ManifestFileMaxByteCount < self.Deflated.ArchiveByteCount ||
			self.Deflated.ArchiveByteCount-self.Deflated.Offset < self.Deflated.ByteCount {
			return "the file " + self.Name + " outside the archive that holds it"
		}
	}
	return ""
}

// Nil when the model entry is whole.
func (self *InferManifestModel) validate(settings *InferSettings) error {
	if self.Family != "" && (inferModelPartFault(self.Family) != "" || len(self.Family) > settings.NameMaxByteCount) {
		return inferManifestFault("invalid model family")
	}
	if fault := inferModelPartFault(self.Model); fault != "" {
		return inferManifestFault("a model with %s", fault)
	}
	// bounded before any message names it
	if settings.NameMaxByteCount < len(computeLocalProvider)+len(self.Model)+inferEffortMaxByteCount()+2 {
		return inferManifestFault("a model whose names pass %d bytes", settings.NameMaxByteCount)
	}
	fault := func(format string, a ...any) error {
		return inferManifestFault("the model %s: %s", self.Model, fmt.Sprintf(format, a...))
	}
	if !self.Amplifiers.valid(self.ContextWindow, self.Efforts) {
		return fault("invalid amplifier settings")
	}
	if _, _, valid := inferHarnessStrength(self.HarnessStrength, self.Measured, self.MeasuredOn, false); !valid || !self.HarnessSettings.valid() || !self.HarnessSettings.supports(self.Efforts) {
		return fault("unknown harness strength")
	}
	if len(self.Efforts) == 0 {
		return fault("no effort")
	}
	for i, effort := range self.Efforts {
		if !effort.Valid() {
			return fault("an unknown effort")
		}
		if slices.Contains(self.Efforts[:i], effort) {
			return fault("the effort %s twice", effort)
		}
	}
	if !slices.Contains(self.Efforts, self.DefaultEffort) {
		return fault("a default effort it does not list")
	}
	if self.ContextWindow <= 0 || self.MaxOutput <= 0 || self.ContextWindow < self.MaxOutput {
		return fault("a context window and maximum output that are not positive, the output within the window")
	}
	if !slices.Contains(self.Modalities, InferModalityText) {
		return fault("no text modality")
	}
	for i, modality := range self.Modalities {
		if !slices.Contains(inferModalities, modality) || slices.Contains(self.Modalities[:i], modality) {
			return fault("an unknown or repeated modality")
		}
	}
	if self.License == "" {
		return fault("no license")
	}
	if self.MinMemoryByteCount <= 0 {
		return fault("no minimum memory")
	}
	if self.DecodeByteCount < 0 || settings.ManifestFileMaxByteCount < self.DecodeByteCount {
		return fault("weights read for a token outside 0 to %d bytes", settings.ManifestFileMaxByteCount)
	}
	if len(self.Accelerators) == 0 {
		return fault("no accelerator")
	}
	for i, accelerator := range self.Accelerators {
		if !slices.Contains(inferAccelerators, accelerator) || slices.Contains(self.Accelerators[:i], accelerator) {
			return fault("an unknown or repeated accelerator")
		}
	}
	if len(self.Files) == 0 {
		return fault("no file")
	}
	if self.Template != nil && !self.Template.valid() {
		return fault("a chat template without a name of its own and a pin")
	}
	if !inferManifestControlTokensValid(self.ControlTokens) {
		return fault("control tokens that aren't each once, of 3 to 64 plain characters, or more than 256 of them")
	}
	names := map[string]bool{}
	for _, file := range self.Files {
		if file == nil {
			return fault("an empty file")
		}
		if fileFault := file.fault(settings); fileFault != "" {
			return fault("%s", fileFault)
		}
		if !inferManifestSha256Pattern().MatchString(file.IndexSha256) {
			return fault("the file %s with no index pin", file.Name)
		}
		if file.Deflated != nil {
			return fault("the file %s in an archive, which the api serves no chunk of", file.Name)
		}
		if names[file.Name] {
			return fault("the file %s twice", file.Name)
		}
		names[file.Name] = true
		if file.Accelerator != "" && !slices.Contains(self.Accelerators, file.Accelerator) {
			return fault("the file %s for an accelerator the model does not list", file.Name)
		}
		for i, platform := range file.Platforms {
			if platformFault := inferManifestPlatformFault(platform); platformFault != "" {
				return fault("the file %s for %s", file.Name, platformFault)
			}
			if slices.Contains(file.Platforms[:i], platform) {
				return fault("the file %s names a platform twice", file.Name)
			}
		}
	}
	for _, rate := range self.DecodeRates {
		if rate == nil || rate.Device == "" || !slices.Contains(self.Accelerators, rate.Accelerator) ||
			!(0 < rate.TokensPerSecond) || math.IsInf(rate.TokensPerSecond, 0) {
			return fault("a decode rate with no device, an accelerator it does not list, or no positive rate")
		}
	}
	return nil
}
