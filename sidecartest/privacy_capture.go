// §22.7's privacy harness, its core: what must never reach a server and where to look for it. A test
// plants canaries in every user field, testHookSecret hands over every key a sidecar creates, derives
// or unwraps, and a test may forbid a value it chose; the capture points (privacy_handler.go,
// privacy_frame.go, privacy_sources.go, privacy_store.go) and the stores hold what servers saw, and from
// M2 what a Community holder's keyless storage service and the copies of its store hold (CC5); and Scan
// looks for every needle in every capture, raw and encoded, and in every view decompression and decoding
// open (privacy_scan.go, privacy_encode.go, privacy_decompress.go). Zero findings is the pass.
//
// A value a server may see is declared against its row of §2.8's list, and passes only while that row
// exists (I-18). mx-4's listener input, §2.8's one exception, is excluded by its class and nothing
// broader.
//
// Safe for concurrent use.

package sidecartest

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/urnetwork/connect"
)

// The shortest value the scan can look for at all: its prefilter reads one 8-byte word at a time
// (privacy_scan.go), a width the algorithm fixes rather than a tunable.
const privacyValueMinByteCount = 8

// The IV of an AEAD, a width the algorithms fix.
const privacyIvByteCount = 12

// What a capture's canaries are made of, and the shortest secret it looks for in every form.
type PrivacyCaptureSettings struct {
	// A canary's length in bytes: §22.7's 32 random bytes, whose text is 52 base32 characters. At least
	// privacyValueMinByteCount, or the scan could not look for it.
	CanaryByteCount int
	// The shortest secret or forbidden value looked for in every form, in bytes: one shorter would turn
	// up by chance in any hash or ciphertext once encoded, so the scan refuses such a secret, as a
	// finding, rather than search for it or drop it, and looks for such a forbidden value raw alone. 16.
	SecretMinByteCount int
	// How many bytes of frames (CC2) are held for the scan. Past it those held are scanned at once and let go. 256 MiB;
	// 0 holds every one.
	FrameHeldByteCount int64
	// The longest text a client registers of itself at api, which the exchange then tells the network's other clients. 4096.
	PeerTextMaxByteCount int
	// About how long a chunk is where response bodies are held by their chunks (HoldChunks): one is at least a quarter of
	// it, unless its body ends, and at most eight times. 1 KiB.
	ChunkByteCount int
	// How many items a scan reads at once, each on a processor of its own: at most 8, for the views of each are held while
	// it is read.
	ScanItemConcurrency int
	// How many streams of unknown length it reads at once beside those, a store's object or key each: 32. Most are short,
	// and spend their time on the way from their store rather than on a processor. The bytes below bound their views.
	ScanStreamConcurrency int
	// How many bytes the items a scan reads at once may have together: 128 MiB. A larger item is read alone.
	ScanItemsByteCount int64
	// How much of a stream of unknown length is read before it counts as the most a scan keeps of one for its views: 1
	// MiB, which it counts as until then. Most objects and keys end within it.
	ScanProbeByteCount int64
	// How often one scan lists a tree whose files go as it reads them, before it refuses those: 16.
	ScanTreeListingCount int
}

// A new instance on every call.
func DefaultPrivacyCaptureSettings() *PrivacyCaptureSettings {
	return &PrivacyCaptureSettings{
		CanaryByteCount:       32,
		SecretMinByteCount:    16,
		FrameHeldByteCount:    256 * 1024 * 1024,
		PeerTextMaxByteCount:  4096,
		ChunkByteCount:        1024,
		ScanItemConcurrency:   min(runtime.GOMAXPROCS(0), 8),
		ScanStreamConcurrency: 32,
		ScanItemsByteCount:    128 * 1024 * 1024,
		ScanProbeByteCount:    1024 * 1024,
		ScanTreeListingCount:  16,
	}
}

// A canary's text: lower-case RFC 4648 base32 with no padding, 52 characters for 32 bytes, which a DNS
// label, a path, a local part and a query all hold, and which a product's lower-casing leaves alone.
var canaryTextEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// Where a value was captured: one of §22.7's capture points, CC1 to CC5, and the path within it. A
// class names a path a real bug would take, so sidecar_leaktest can put a canary through it
// (leak_enabled.go, privacy_store_leak.go). A bare point, "CC4", is still a class, for an item a test
// adds by hand.
type PrivacyClass string

// The capture point: CC1, CC2, CC3, CC4 or CC5.
func (self PrivacyClass) Point() string {
	point, _, _ := strings.Cut(string(self), "/")
	return point
}

// Whether the class names a capture point.
func (self PrivacyClass) Valid() bool {
	switch self.Point() {
	case "CC1", "CC2", "CC3", "CC4", "CC5":
		return true
	}
	return false
}

// The classes the harness captures through. Each names the path a real bug would take into it.
const (
	// An engine's handler, request and response alike (§22.7's CC1).
	PrivacyClassHandler PrivacyClass = "CC1/handler"
	// mxedge's report and role-mail listener input at rpt.bringyour.com, §2.8's one exception (mx-4):
	// captured, and never scanned.
	PrivacyClassMx4Input PrivacyClass = "CC1/mx-4"
	// A TransferFrame through the exchange (CC2).
	PrivacyClassFrame PrivacyClass = "CC2/frame"
	// An object in a metadata or segment cluster: its key, body and metadata (CC3).
	PrivacyClassObject PrivacyClass = "CC3/object"
	// A Redis key and its value (CC3).
	PrivacyClassRedis PrivacyClass = "CC3/redis"
	// A sidecar Postgres row, at T3 (CC3).
	PrivacyClassPostgres PrivacyClass = "CC3/postgres"
	// A usage batch a meter sent (CC3).
	PrivacyClassUsage PrivacyClass = "CC3/usage"
	// A task request (CC3).
	PrivacyClassTask PrivacyClass = "CC3/task"
	// A log line (CC4).
	PrivacyClassLog PrivacyClass = "CC4/log"
	// A metric's name, help and label values (CC4).
	PrivacyClassMetric PrivacyClass = "CC4/metric"
	// A push hint's topic and body (CC4).
	PrivacyClassHint PrivacyClass = "CC4/hint"
	// A process's environment (CC4).
	PrivacyClassEnv PrivacyClass = "CC4/env"
	// A hook's payload or answer (CC4).
	PrivacyClassHook PrivacyClass = "CC4/hook"
	// An MCP tool's result (CC4).
	PrivacyClassMcp PrivacyClass = "CC4/mcp"
	// From M2, a Community holder's <state>/store/<network_id>/, which its keyless storage service fills
	// with sealed objects alone (CC5; owner decision 816), read through AddDirectory.
	PrivacyClassStore PrivacyClass = "CC5/store"
	// From M2, a ur storage export directory: the store's sealed objects as they are and a manifest (CC5).
	PrivacyClassExport PrivacyClass = "CC5/export"
	// From M8, an indexer enclave's whole persistent volume, which its provider's host reads (CC5; owner
	// decision 816's answer 12).
	PrivacyClassVolume PrivacyClass = "CC5/volume"
	// From M8, a phone's OS backup of its island (CC5; owner decision 816's answer 16).
	PrivacyClassBackup PrivacyClass = "CC5/backup"
)

// One thing the scan reads.
type PrivacyItem struct {
	Class PrivacyClass
	// What it is, so a finding says where: "redis {x}y", "object head/a/_", "log".
	Name string
	Body []byte
	// When set, read in place of Body: a large object streams through the scan.
	Open func() (io.ReadCloser, error)
	// About how long that stream is, for a scan's budget alone. 0 where nobody knows.
	openByteCount int64
	// The tree in use that listed the item, and what tells it that the item's file is gone (privacy_store.go).
	tree *privacyTree
	gone func()
	// When set, the body in place of Body (HoldChunks).
	chunked *privacyChunkedBody
}

// The body of an item that is not a stream.
func (self *PrivacyItem) heldBody() []byte {
	if self.chunked != nil {
		return self.chunked.bytes(nil)
	}
	return self.Body
}

// What a needle is.
const (
	privacyNeedleCanary     = "canary"
	privacyNeedleCanaryText = "canary text"
	privacyNeedleSecret     = "secret"
	privacyNeedleValue      = "value"
)

type privacyNeedle struct {
	// the canary's kind, the secret's kind, or the value's label
	label string
	kind  string
	body  []byte
}

// A canary, key or forbidden value where it must not be, or a secret the scan refused to look for.
type PrivacyFinding struct {
	// The canary's kind, the secret's kind or the value's label.
	Needle string
	// canary, canary text, secret or value; refused for a secret too short to look for.
	NeedleKind string
	Class      PrivacyClass
	// The item it was in: "redis {x}y", "log".
	Source string
	// Where, in the view it was found in.
	Offset int64
	// How it was encoded: raw, hex, base64, base64url, base32, base32hex, percent, utf-16le, utf-16be.
	Form string
	// The views opened to find it, outermost first: "gzip > quoted-printable". Empty: the item itself.
	View string
}

func (self *PrivacyFinding) String() string {
	if self.NeedleKind == privacyNeedleRefused {
		return fmt.Sprintf("%s %s: %s", self.NeedleKind, self.Needle, self.Form)
	}
	where := self.Source
	if self.View != "" {
		where += " through " + self.View
	}
	return fmt.Sprintf("%s %s in %s %s at %d as %s", self.NeedleKind, self.Needle, self.Class, where, self.Offset, self.Form)
}

// A finding's NeedleKind for what a rule found: a secret the scan refused, a frame not sealed.
const (
	privacyNeedleRefused  = "refused"
	privacyNeedleUnsealed = "unsealed frame"
)

// A value a server may see, by §2.8's row: hits of its kind in its class pass, those alone that allowed takes where the
// declaration names it.
type privacyDeclaration struct {
	rowId   string
	kind    string
	class   PrivacyClass
	allowed func(finding *PrivacyFinding) bool
}

// A credential a server is handed to check, or hands to its owner: hits of a secret of its kind pass in that server's
// own traffic alone.
type privacyCredentialRule struct {
	kindPrefix   string
	class        PrivacyClass
	sourcePrefix string
	// what an item must also say, as a request's head its route, nil for every item
	says *regexp.Regexp
}

type PrivacyCapture struct {
	settings *PrivacyCaptureSettings

	stateLock sync.Mutex
	needles   []*privacyNeedle
	// what a rule found rather than a needle: a secret refused, a frame not sealed
	ruleFindings []*PrivacyFinding
	items        []*PrivacyItem
	sources      []func() []*PrivacyItem
	declarations []*privacyDeclaration
	// the credentials each server's own traffic carries
	credentialRules []*privacyCredentialRule
	// each request a server took, in order (RequestLog)
	requests []*privacyRequest
	// each frame's size, by pair, in order (FrameSizes)
	frameSizes map[privacyPair][]int
	// the frames held, and what a scan found in those let go (settleFrames)
	frames            []*PrivacyItem
	frameByteCount    int64
	frameReleaseCount int
	settledFrameCount int
	settledFindings   []*PrivacyFinding
	// where each client's connections to the exchange came from
	exchangeAddresses map[connect.Id][]netip.Addr
	// built from needles when Scan first needs it, and given those added since at the next, or built again where another
	// scan still reads it
	matcher            *privacyMatcher
	matcherNeedleCount int
	// forms the scanner leaves out, which only the self-test's mutants set (leak_test.go)
	withoutForms []string
	// The forwarding scenario verifies an intended six-digit confirmation code as an application value.
	mailForwardCode bool
	// set where response bodies are held by their chunks (HoldChunks)
	chunks *privacyChunks
}

// A capture on the default settings.
func NewPrivacyCapture() *PrivacyCapture {
	return NewPrivacyCaptureWithSettings(DefaultPrivacyCaptureSettings())
}

func NewPrivacyCaptureWithSettings(settings *PrivacyCaptureSettings) *PrivacyCapture {
	return &PrivacyCapture{settings: settings}
}

func (self *PrivacyCapture) newCanaryBytes() []byte {
	body := make([]byte, self.settings.CanaryByteCount)
	if _, err := rand.Read(body); err != nil {
		panic(err)
	}
	return body
}

// A fresh canary of kind: the settings' random bytes, 32 by default, for a field that holds bytes, such
// as a file's contents or a mail body. Every form of them is looked for.
func (self *PrivacyCapture) Canary(kind string) []byte {
	body := self.newCanaryBytes()
	self.addNeedle(&privacyNeedle{label: kind, kind: privacyNeedleCanary, body: bytes.Clone(body)})
	return body
}

// A fresh canary of kind for a text field, a path, a name, a message or a query: the settings' random
// bytes as lower-case base32 characters, 52 of them for the default 32 bytes. The bytes and the text are
// both looked for, each in every form.
func (self *PrivacyCapture) CanaryText(kind string) string {
	body := self.newCanaryBytes()
	text := canaryTextEncoding.EncodeToString(body)
	// the text first: it is also the bytes' base32, and a finding at one offset names the text
	self.addNeedle(&privacyNeedle{label: kind, kind: privacyNeedleCanaryText, body: []byte(text)})
	self.addNeedle(&privacyNeedle{label: kind, kind: privacyNeedleCanary, body: body})
	return text
}

// testHookSecret's sink: every key created, derived or unwrapped is looked for from now on. One under
// the settings' SecretMinByteCount, 16 bytes, is refused, and the refusal is a finding, so a test cannot
// pass with a key it never searched for. An AEAD's IV is 12 bytes, which turn up raw by chance about never:
// it is looked for raw, as a short value of Forbid's is.
func (self *PrivacyCapture) AddSecret(kind string, secret []byte) {
	if len(secret) < self.settings.SecretMinByteCount {
		if self.addMailForwardCode(kind, secret) {
			return
		}
		if len(secret) == privacyIvByteCount && strings.HasSuffix(kind, "_iv") {
			self.addNeedle(&privacyNeedle{label: kind, kind: privacyNeedleValue, body: bytes.Clone(secret)})
			return
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.ruleFindings = append(self.ruleFindings, &PrivacyFinding{
			Needle:     kind,
			NeedleKind: privacyNeedleRefused,
			Form:       fmt.Sprintf("a %d-byte secret is under %d bytes, so its encodings turn up by chance: give the hook the key itself", len(secret), self.settings.SecretMinByteCount),
		})
		return
	}
	self.addNeedle(&privacyNeedle{label: kind, kind: privacyNeedleSecret, body: bytes.Clone(secret)})
}

// A value the test chose that no capture may hold: an address, a name (I-13). Looked for in every form
// at the settings' SecretMinByteCount, 16 bytes, and over; a shorter one raw alone, upper or lower case,
// since its encodings turn up by chance. Under 8 bytes it cannot be looked for at all, and the refusal is
// a finding.
func (self *PrivacyCapture) Forbid(label string, value []byte) {
	if len(value) < privacyValueMinByteCount {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.ruleFindings = append(self.ruleFindings, &PrivacyFinding{
			Needle:     label,
			NeedleKind: privacyNeedleRefused,
			Form:       fmt.Sprintf("a %d-byte value is under the scan's %d", len(value), privacyValueMinByteCount),
		})
		return
	}
	self.addNeedle(&privacyNeedle{label: label, kind: privacyNeedleValue, body: bytes.Clone(value)})
}

func (self *PrivacyCapture) addNeedle(needle *privacyNeedle) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.needles = append(self.needles, needle)
}

// Declares that a server may see kind's canaries in class, as row rowId of §2.8's list says: a hit
// that matches passes. A row the list does not hold, or holds withdrawn, is an error, and declares
// nothing, so a value with no row still fails the scan (I-18).
func (self *PrivacyCapture) Declare(rowId string, kind string, class PrivacyClass) error {
	return self.declare(rowId, kind, class, nil)
}

// As Declare, for a row that names one store or one key of a class: a hit passes only where allowed takes it, by the
// item it was in, its form and its view, and any other of the class stays a finding. Scan calls allowed on each hit.
func (self *PrivacyCapture) DeclareWhere(rowId string, kind string, class PrivacyClass, allowed func(finding *PrivacyFinding) bool) error {
	if allowed == nil {
		return fmt.Errorf("declare %s: nothing says which hits pass", rowId)
	}
	return self.declare(rowId, kind, class, allowed)
}

func (self *PrivacyCapture) declare(rowId string, kind string, class PrivacyClass, allowed func(finding *PrivacyFinding) bool) error {
	if !class.Valid() {
		return fmt.Errorf("declare %s: %q is no capture class", rowId, class)
	}
	list, err := LoadMetadataList()
	if err != nil {
		return fmt.Errorf("declare %s: %w", rowId, err)
	}
	row := list.Row(rowId)
	if row == nil {
		return fmt.Errorf("declare %s: §2.8's list has no such row", rowId)
	}
	if !row.Live() {
		return fmt.Errorf("declare %s: the row is withdrawn", rowId)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.declarations = append(self.declarations, &privacyDeclaration{rowId: rowId, kind: kind, class: class, allowed: allowed})
	return nil
}

// Lets a secret whose kind starts with kindPrefix pass in class's items whose source starts with sourcePrefix: a
// caller's bearer in the traffic of the server that checks it, a token in the answer that mints it. The same secret in
// a log, a store, a push or another server's traffic is still a finding.
func (self *PrivacyCapture) ExpectCredential(kindPrefix string, class PrivacyClass, sourcePrefix string) error {
	return self.ExpectCredentialAt(kindPrefix, class, sourcePrefix, nil)
}

// As ExpectCredential, in the items that say what says matches alone: a request's head begins with its method and its
// route, so a server that takes a credential on some routes takes it on no other.
func (self *PrivacyCapture) ExpectCredentialAt(kindPrefix string, class PrivacyClass, sourcePrefix string, says *regexp.Regexp) error {
	if kindPrefix == "" || sourcePrefix == "" || !class.Valid() {
		return fmt.Errorf("a credential rule names a secret's kind, a capture class and a server: %q, %q, %q", kindPrefix, class, sourcePrefix)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.credentialRules = append(self.credentialRules, &privacyCredentialRule{kindPrefix: kindPrefix, class: class, sourcePrefix: sourcePrefix, says: says})
	return nil
}

// Anything a test or a harness captured. class must name a capture point.
func (self *PrivacyCapture) Add(class PrivacyClass, source string, body []byte) {
	self.AddItem(&PrivacyItem{Class: class, Name: source, Body: body})
}

// As Add, with an item.
func (self *PrivacyCapture) AddItem(item *PrivacyItem) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.items = append(self.items, item)
}

// A source read at each scan, for what changes as a test runs: a store's contents, an edge's records.
// Each item it returns names its own class and source.
func (self *PrivacyCapture) AddSource(source func() []*PrivacyItem) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sources = append(self.sources, source)
}

// How many items of a class the capture holds now, so a test can see the scan had something to read.
// A bare point counts every class under it.
func (self *PrivacyCapture) ItemCount(class PrivacyClass) int {
	count := 0
	items, _ := self.snapshot()
	for _, item := range items {
		if item.Class == class || (class == PrivacyClass(class.Point()) && item.Class.Point() == string(class)) {
			count += 1
		}
	}
	if class == PrivacyClassFrame || class == PrivacyClass(PrivacyClassFrame.Point()) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		count += self.settledFrameCount
	}
	return count
}

// The bodies recorded under name, in the order they were taken, for a case that reads what a server was sent beside the
// scan. What a source answers at each scan, and what a scan streams, is not among them.
func (self *PrivacyCapture) Bodies(class PrivacyClass, name string) [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	bodies := [][]byte{}
	for _, item := range slices.Concat(self.items, self.frames) {
		if item.Class == class && item.Name == name && item.Open == nil {
			bodies = append(bodies, item.heldBody())
		}
	}
	return bodies
}

// Where a capture stood as a scan read it, for a scan of what came after (ScanSince).
type PrivacyMark struct {
	itemCount  int
	frameCount int
	// how often the frames held had been let go, after which a count of them says nothing
	frameReleaseCount   int
	settledFrameCount   int
	settledFindingCount int
	ruleFindingCount    int
}

// Everything held and everything the sources answer now, with where the items and frames stood.
func (self *PrivacyCapture) snapshot() ([]*PrivacyItem, *PrivacyMark) {
	var items []*PrivacyItem
	var sources []func() []*PrivacyItem
	mark := &PrivacyMark{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		items = slices.Concat(self.items, self.frames)
		sources = slices.Clone(self.sources)
		mark.itemCount, mark.frameCount, mark.frameReleaseCount = len(self.items), len(self.frames), self.frameReleaseCount
	}()
	for _, source := range sources {
		items = append(items, source()...)
	}
	return items, mark
}

// What one scan read and found.
type PrivacyScanReport struct {
	Findings []*PrivacyFinding
	// How many items the scan was given, by class: mx-4's input among them, which it does not read.
	ClassItemCounts map[PrivacyClass]int
	// Where the capture stood, for ScanSince. Nil for a scan of items alone.
	Mark *PrivacyMark
	// How much was read of the items so far, and how much more was not read again (HoldChunks).
	ReadByteCount, RepeatedByteCount int64
}

// Every needle found where it must not be, and every secret refused. Zero findings is the pass
// (§22.7). A hit a declaration covers is not a finding, and mx-4's listener input is never read.
func (self *PrivacyCapture) Scan() []*PrivacyFinding {
	return self.ScanReport().Findings
}

// As Scan, with what it read, from one reading of every source.
func (self *PrivacyCapture) ScanReport() *PrivacyScanReport {
	items, mark := self.snapshot()
	return self.scanHeld(items, &PrivacyMark{}, mark)
}

// Scans what the capture took after mark, a ScanReport's: what a server was asked, an exchange carried and a rule
// refused as a world closed. No source is read again, since the stores the sources read have closed by then. mark nil
// is a capture that no scan has read, whose items and frames are all scanned.
func (self *PrivacyCapture) ScanSince(mark *PrivacyMark) *PrivacyScanReport {
	if mark == nil {
		mark = &PrivacyMark{}
	}
	var items []*PrivacyItem
	now := &PrivacyMark{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		frames := self.frames
		if self.frameReleaseCount == mark.frameReleaseCount {
			frames = frames[mark.frameCount:]
		}
		items = slices.Concat(self.items[mark.itemCount:], frames)
		now.itemCount, now.frameCount, now.frameReleaseCount = len(self.items), len(self.frames), self.frameReleaseCount
	}()
	return self.scanHeld(items, mark, now)
}

// Scans items, and takes with what they hold what the rules refused and the frames let go showed since from. now, which
// names where the items stood, is completed with where those did.
func (self *PrivacyCapture) scanHeld(items []*PrivacyItem, from *PrivacyMark, now *PrivacyMark) *PrivacyScanReport {
	findings, refusals, classItemCounts := self.matchItems(items)
	now.ruleFindingCount = len(refusals)
	report := &PrivacyScanReport{Findings: append(refusals[from.ruleFindingCount:], findings...), ClassItemCounts: classItemCounts, Mark: now}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	report.ReadByteCount, report.RepeatedByteCount = self.matcher.readByteCount.Load(), self.matcher.repeatedByteCount.Load()
	now.settledFrameCount, now.settledFindingCount = self.settledFrameCount, len(self.settledFindings)
	report.Findings = append(report.Findings, self.settledFindings[from.settledFindingCount:]...)
	if settled := self.settledFrameCount - from.settledFrameCount; 0 < settled {
		report.ClassItemCounts[PrivacyClassFrame] += settled
	}
	return report
}

// As ScanReport, over items alone: what was captured once the stores the capture's sources read have closed.
func (self *PrivacyCapture) ScanItems(items []*PrivacyItem) *PrivacyScanReport {
	return self.scanItems(items)
}

func (self *PrivacyCapture) scanItems(items []*PrivacyItem) *PrivacyScanReport {
	findings, refusals, classItemCounts := self.matchItems(items)
	return &PrivacyScanReport{Findings: append(refusals, findings...), ClassItemCounts: classItemCounts}
}

// What items alone hold that they may not. What a rule refused, a secret or a frame, is the capture's own scan's to say.
func (self *PrivacyCapture) FindIn(items []*PrivacyItem) []*PrivacyFinding {
	findings, _, _ := self.matchItems(items)
	return findings
}

// What the needles are found in, of items, beside what a rule has refused so far.
func (self *PrivacyCapture) matchItems(items []*PrivacyItem) (findings []*PrivacyFinding, refusals []*PrivacyFinding, classItemCounts map[PrivacyClass]int) {
	var matcher *privacyMatcher
	var declarations []*privacyDeclaration
	var credentialRules []*privacyCredentialRule
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		switch {
		case self.matcher == nil, self.matcherNeedleCount != len(self.needles) && 0 < self.matcher.scanCount:
			self.matcher = newPrivacyMatcher(self.needles, self.withoutForms, self.settings.SecretMinByteCount)
		case self.matcherNeedleCount != len(self.needles):
			self.matcher.add(self.needles[self.matcherNeedleCount:])
		}
		self.matcherNeedleCount = len(self.needles)
		matcher = self.matcher
		matcher.scanCount++
		refusals = slices.Clone(self.ruleFindings)
		declarations = slices.Clone(self.declarations)
		credentialRules = slices.Clone(self.credentialRules)
	}()
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		matcher.scanCount--
	}()
	classItemCounts = map[PrivacyClass]int{}
	declared := func(item *PrivacyItem, finding *PrivacyFinding) bool {
		return slices.ContainsFunc(declarations, func(declaration *privacyDeclaration) bool {
			return declaration.kind == finding.Needle && declaration.class == finding.Class &&
				(declaration.allowed == nil || declaration.allowed(finding))
		}) || slices.ContainsFunc(credentialRules, func(rule *privacyCredentialRule) bool {
			return finding.NeedleKind == privacyNeedleSecret && finding.Class == rule.class &&
				strings.HasPrefix(finding.Needle, rule.kindPrefix) && strings.HasPrefix(finding.Source, rule.sourcePrefix) &&
				(rule.says == nil || rule.says.Match(item.heldBody()))
		})
	}
	// the matcher is only read from here on; the findings keep the items' order
	for listingCount := 1; 0 < len(items); listingCount++ {
		for i, itemFindings := range self.scanWith(matcher, items) {
			item := items[i]
			classItemCounts[item.Class] += 1
			for _, bodyFinding := range itemFindings {
				// under this item's own name, where the body was read for another
				itemFinding := *bodyFinding
				itemFinding.Class, itemFinding.Source = item.Class, item.Name
				finding := &itemFinding
				if !declared(item, finding) {
					findings = append(findings, finding)
				}
			}
		}
		var goneFindings []*PrivacyFinding
		items, goneFindings = privacyRelistedItems(items, listingCount < self.settings.ScanTreeListingCount)
		findings = append(findings, goneFindings...)
	}
	return findings, refusals, classItemCounts
}

// What a scan of items has yet to read since files of their trees went as it came to them: those trees as they stand
// now. Where relist is false, the scan has listed them often enough, and each file that went is refused.
func privacyRelistedItems(items []*PrivacyItem, relist bool) (relistedItems []*PrivacyItem, findings []*PrivacyFinding) {
	trees := map[*privacyTree]bool{}
	for _, item := range items {
		if item.tree == nil || trees[item.tree] {
			continue
		}
		trees[item.tree] = true
		goneSources := item.tree.takeGone()
		if relist && 0 < len(goneSources) {
			relistedItems = append(relistedItems, item.tree.items()...)
			continue
		}
		for _, source := range goneSources {
			findings = append(findings, &PrivacyFinding{Needle: source, NeedleKind: privacyNeedleRefused, Class: item.Class, Source: source,
				Form: "the tree's files went faster than the scan could list them, so nothing in this one was read"})
		}
	}
	return relistedItems, findings
}

// What the matcher finds in each of givenItems, several read at once. A body that several hold alike is read once.
func (self *PrivacyCapture) scanWith(matcher *privacyMatcher, givenItems []*PrivacyItem) [][]*PrivacyFinding {
	items, itemAts := privacyDistinctItems(givenItems)
	itemFindings := make([][]*PrivacyFinding, len(items))
	budget := newPrivacyScanBudget(self.settings.ScanItemsByteCount)
	scan := func(at int) {
		release := budget.take(matcher.itemByteCount(items[at], self.settings.ScanProbeByteCount))
		defer func() { release() }()
		itemFindings[at] = matcher.scanItem(items[at], self.settings.ScanProbeByteCount, func() {
			// given back first, so that no two wait for what the other has
			release()
			release = budget.take(int64(matcher.decode.MaxViewByteCount))
		})
	}
	var sizedAts, streamAts []int
	for at, item := range items {
		switch {
		case item.Class == PrivacyClassMx4Input:
		case item.Open != nil && item.openByteCount <= 0:
			streamAts = append(streamAts, at)
		default:
			sizedAts = append(sizedAts, at)
		}
	}
	var scans sync.WaitGroup
	scanAll := func(ats []int, concurrency int) {
		var taken atomic.Int64
		for range min(max(1, concurrency), len(ats)) {
			scans.Go(func() {
				for next := int(taken.Add(1)) - 1; next < len(ats); next = int(taken.Add(1)) - 1 {
					scan(ats[next])
				}
			})
		}
	}
	scanAll(sizedAts, self.settings.ScanItemConcurrency)
	scanAll(streamAts, self.settings.ScanStreamConcurrency)
	scans.Wait()
	givenFindings := make([][]*PrivacyFinding, len(givenItems))
	for i := range givenItems {
		givenFindings[i] = itemFindings[itemAts[i]]
	}
	return givenFindings
}

// How many keys the test hook and the case gave the scan to look for (AddSecret).
func (self *PrivacyCapture) secretCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := 0
	for _, needle := range self.needles {
		if needle.kind == privacyNeedleSecret {
			count += 1
		}
	}
	return count
}

// How many canaries, keys and forbidden values the scan looks for.
func (self *PrivacyCapture) needleCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.needles)
}

// Every canary planted, by its kind: what a person's device shows of each, its bytes or its text.
func (self *PrivacyCapture) canaryKindBodies() map[string][][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kindBodies := map[string][][]byte{}
	textKinds := map[string]bool{}
	for _, needle := range self.needles {
		if needle.kind == privacyNeedleCanaryText {
			textKinds[needle.label] = true
			kindBodies[needle.label] = append(kindBodies[needle.label], needle.body)
		}
	}
	for _, needle := range self.needles {
		// a text canary's own bytes are looked for in a scan and shown by nothing
		if needle.kind == privacyNeedleCanary && !textKinds[needle.label] {
			kindBodies[needle.label] = append(kindBodies[needle.label], needle.body)
		}
	}
	return kindBodies
}
