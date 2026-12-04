// computetest.ComputePrivacy (CTEST-M12-04; DESIGN-COMPUTE §18's Privacy row, §14.6, D-CSRV-2, IC-2, IC-13, R-CCTX-3,
// I-18): DESIGN §22.7's guard extended to compute-1 to compute-11, on T2. compute-1 to compute-11 are the whole of what
// the servers keep (D-CSRV-2), so the harness holds the broker to three things:
//
//	canaries   a test plants canaries in every compute field no server may see, prompts and system text, outputs, tool
//	           calls and results, files, a search's query, objective and nonce, a calendar link's secret, a connection's
//	           token, an enclave's commands and files, a provisioning bundle (ComputeCanary...), and hands each call's
//	           cache salt and the payee over as values no capture may hold; the scan finds none of them anywhere, in
//	           plaintext or any encoding, a canary inside an envelope being ciphertext there
//	salts      independent runs use distinct salts (CheckCacheSalts, QD-1653)
//	ciphertext the envelope's, the sealed payee's and any other body's ciphertext a test sends, and each admission's
//	           address, forbidden by value in what servers keep and log alone, CC3 and CC4 (ForbidKept): the row's log
//	           scan for envelope or body bytes. CC1 holds them in transit, as compute-5 and compute-10 say it may
//	stores     every key the broker's Redis instances hold is a family of compute-1 to compute-11 and of no other row
//	           (CheckStores, with I-18's guard over the same keys); compute-11's counts carry no network, sidecar, member
//	           or client id (CheckOutcomeCounts); and a route the design flags NoLog, the search authorize route, has no
//	           service log line at all (CheckNoLogRoutes)
//
// The capture points, per broker (NewBroker or Attach):
//
//	CC1  the engine's handler, request and response alike, through PrivacyCapture.WrapHandler, which passes a stream's
//	     flushes on; a route that hijacks its connection, the tunnel, cannot pass through that wrapper, so its bytes are
//	     captured at the relay instead, both ways, from the hijack on (WrapHandler below)
//	CC3  both Redis instances, the main one and {cmpa}'s, as SCAN+DUMP gives them (a FakeRedis's Dump), and the stand-in
//	     tables' rows the broker reads on T2, compute_catalog_version's; an area adds its own store's rows (AddKeptSource)
//	CC4  the service log's lines, rendered as production renders them (computeservice.NewLoggerComputeServiceLog), the
//	     engine's logger at every level, and every metric's name and label values
//
// ComputePrivacyScenario is what an area's test runs its flow under (a call, a search, an enclave): the harness builds
// the broker, the area plants its canaries and drives the flow, and RunComputePrivacyScenario fails the test for every
// finding. Each area adds its flow's run as its handlers land; this file owns the harness. T3's scan over the block's
// tables, Redis and logs is CTEST-M12-05's.
//
// Safe for concurrent use.

package computetest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The compute fields no server may see, as a canary's kind names each in a finding.
const (
	ComputeCanaryPrompt          = "compute prompt"
	ComputeCanarySystemText      = "compute system text"
	ComputeCanaryOutput          = "compute output"
	ComputeCanaryToolCall        = "compute tool call"
	ComputeCanaryToolResult      = "compute tool result"
	ComputeCanaryFile            = "compute file"
	ComputeCanarySearchQuery     = "web search query"
	ComputeCanarySearchObjective = "web search objective"
	ComputeCanarySearchNonce     = "web search nonce"
	ComputeCanaryCalendarSecret  = "calendar link secret"
	ComputeCanaryConnectionToken = "connection token"
	ComputeCanaryEnclaveCommand  = "enclave command"
	ComputeCanaryEnclaveFile     = "enclave file"
	ComputeCanaryProvisioning    = "provisioning bundle"
)

// The values a test hands over that are not canaries, as a finding names each.
const (
	// The cache salt a run sends to the provider as the system text's first line (§6.6), looked for as testHookSecret's are.
	ComputeSecretCacheSalt = "run cache salt"
	// A search's payee, 20 bytes no broker sees (§21.5, IC-15).
	ComputeValuePayee = "web search payee"
	// Each admission's address, read in memory and kept nowhere (compute-5, I-13).
	ComputeValueAdmissionAddress = "admission address"
)

// The service log's source in findings.
const computePrivacyServiceLogSource = "compute service log"

// The capture's name for a compute engine in CC1's items.
const computePrivacyEngineName = "compute"

// A finding's NeedleKind for a store or route the harness could not read: no pass.
const computePrivacyNeedleRefused = "refused"

// The harness's settings (QD-702).
type ComputePrivacySettings struct {
	// The rows of §2.8's list compute's servers may keep, D-CSRV-2's compute-1 to compute-11: a key of the broker's
	// stores whose family no row here names is a finding, even where another row names it.
	RowIds []string
	// How many of the newest catalog versions the stand-in table gives CC3 at a scan: 64, past any test's publishes.
	// Positive.
	CatalogVersionReadCount int
}

// The defaults, the only place one is set.
func DefaultComputePrivacySettings() *ComputePrivacySettings {
	rowIds := []string{}
	for n := 1; n <= 11; n += 1 {
		rowIds = append(rowIds, fmt.Sprintf("compute-%d", n))
	}
	return &ComputePrivacySettings{
		RowIds:                  rowIds,
		CatalogVersionReadCount: 64,
	}
}

// A run observed using a salt, with the id of the run that originally drew it.
type computeCacheSaltUse struct {
	runId      sidecar.Id
	firstRunId sidecar.Id
}

// See the file header.
type ComputePrivacy struct {
	settings *ComputePrivacySettings
	// CC1 to CC4: canaries, secrets and values no capture may hold
	capture *sidecartest.PrivacyCapture
	// CC3 and CC4 alone: what servers may relay in transit and never keep or log
	kept *sidecartest.PrivacyCapture

	stateLock sync.Mutex
	brokers   []*Broker
	// what a store or route that could not be read reported, which Scan returns beside the captures' findings
	refusals []*sidecartest.PrivacyFinding
	// the runs that sent each cache salt, by the salt's line
	saltLineUses map[string][]computeCacheSaltUse
	// compute-11's stores beyond the brokers' Redis: an area's table rows
	outcomeSources []func() []*sidecartest.PrivacyItem
}

// A harness with nothing captured yet. Nil settings take the defaults.
func NewComputePrivacy(settings *ComputePrivacySettings) *ComputePrivacy {
	if settings == nil {
		settings = DefaultComputePrivacySettings()
	}
	return &ComputePrivacy{
		settings:     settings,
		capture:      sidecartest.NewPrivacyCapture(),
		kept:         sidecartest.NewPrivacyCapture(),
		saltLineUses: map[string][]computeCacheSaltUse{},
	}
}

// The capture over CC1 to CC4, for an area that adds a capture point of its own.
func (self *ComputePrivacy) Capture() *sidecartest.PrivacyCapture {
	return self.capture
}

// A fresh canary of kind, 32 random bytes, for a field that holds bytes: a file, an envelope's plaintext.
func (self *ComputePrivacy) Canary(kind string) []byte {
	return self.capture.Canary(kind)
}

// A fresh canary of kind for a text field: a prompt, a query, a command.
func (self *ComputePrivacy) CanaryText(kind string) string {
	return self.capture.CanaryText(kind)
}

// A key no capture may hold, looked for as testHookSecret's are.
func (self *ComputePrivacy) Secret(kind string, secret []byte) {
	self.capture.AddSecret(kind, secret)
}

// Records the cache salt at the start of a call's system text and marks it forbidden in every capture. Supply the
// same id for firstRunId when the run drew its own salt. For a continuation or fork that inherited the salt, supply
// the id of the run that drew it, as established by the session record.
func (self *ComputePrivacy) CacheSalt(runId sidecar.Id, firstRunId sidecar.Id, systemText string) error {
	line, _ := sidecar.InferCacheSaltCut(systemText)
	// a line's salt is the hex between its brackets
	_, saltHex, _ := strings.Cut(strings.TrimSuffix(line, "]"), ":")
	salt, err := hex.DecodeString(saltHex)
	if err != nil || len(salt) == 0 {
		return errors.New("the call's system text starts with no cache salt")
	}
	self.Secret(ComputeSecretCacheSalt, salt)
	use := computeCacheSaltUse{runId: runId, firstRunId: firstRunId}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !slices.Contains(self.saltLineUses[line], use) {
		self.saltLineUses[line] = append(self.saltLineUses[line], use)
	}
	return nil
}

// A value no capture may hold, CC1 included: a payee, a name.
func (self *ComputePrivacy) Forbid(label string, value []byte) {
	self.capture.Forbid(label, value)
}

// A value servers may relay and never keep or log: an envelope's or a sealed payee's ciphertext, an admission's
// address. Looked for in CC3 and CC4 alone.
func (self *ComputePrivacy) ForbidKept(label string, value []byte) {
	self.kept.Forbid(label, value)
}

// Declares that a server may see kind's canaries in class, as rowId of §2.8's list says (PrivacyCapture.Declare).
func (self *ComputePrivacy) Declare(rowId string, kind string, class sidecartest.PrivacyClass) error {
	return self.capture.Declare(rowId, kind, class)
}

// Declares that a server may keep a ForbidKept value of label in class, as rowId says: a direct call's body hash in
// {cmpd_<k_p>} until it settles (compute-1), never in a log.
func (self *ComputePrivacy) DeclareKept(rowId string, label string, class sidecartest.PrivacyClass) error {
	return self.kept.Declare(rowId, label, class)
}

// A store a server keeps beyond the brokers' (an area's table rows on T2), read at each scan into both captures.
// Each item names its class, CC3 or CC4.
func (self *ComputePrivacy) AddKeptSource(source func() []*sidecartest.PrivacyItem) {
	self.capture.AddSource(source)
	self.kept.AddSource(source)
}

// A store compute-11's counts live in beyond the brokers' {cmpo}, an area's table rows, which CheckOutcomeCounts reads.
func (self *ComputePrivacy) AddOutcomeSource(source func() []*sidecartest.PrivacyItem) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.outcomeSources = append(self.outcomeSources, source)
}

// CC4: a logger whose every line, at every level, both captures read under source.
func (self *ComputePrivacy) Logger(source string) sidecar.Logger {
	return &computePrivacyLogger{privacy: self, source: source}
}

func (self *ComputePrivacy) addLine(source string, line string) {
	self.capture.Add(sidecartest.PrivacyClassLog, source, []byte(line))
	self.kept.Add(sidecartest.PrivacyClassLog, source, []byte(line))
}

// A broker whose engine logs through the harness and whose handler CC1 captures, attached for CC3 and CC4. args may
// set anything else; its Log and WrapHandler are the harness's.
func (self *ComputePrivacy) NewBroker(args *BrokerArgs) (*Broker, error) {
	copied := BrokerArgs{}
	if args != nil {
		copied = *args
	}
	copied.Log = self.Logger("compute engine")
	copied.WrapHandler = self.WrapHandler
	broker, err := NewBroker(&copied)
	if err != nil {
		return nil, err
	}
	self.Attach(broker)
	return broker, nil
}

// Reads broker's stores, service log and metrics at each scan. A broker built by NewBroker is attached already; one
// built elsewhere keeps its own handler and logger, which this does not reach.
func (self *ComputePrivacy) Attach(broker *Broker) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.brokers = append(self.brokers, broker)
	}()
	source := func() []*sidecartest.PrivacyItem {
		return self.brokerItems(broker)
	}
	self.capture.AddSource(source)
	self.kept.AddSource(source)
}

// The brokers attached.
func (self *ComputePrivacy) attached() []*Broker {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.brokers)
}

// A Redis instance's keys and values, as a FakeRedis's Dump gives them; false for an instance of another kind, whose
// keys this harness cannot read.
func computePrivacyRedisDump(redis sidecar.Redis) (map[string][]byte, bool) {
	dumper, ok := redis.(interface{ Dump() map[string][]byte })
	if !ok {
		return nil, false
	}
	return dumper.Dump(), true
}

// Notes a store the harness could not read, once a source: a scan that read nothing of it has not passed.
func (self *ComputePrivacy) refuse(class sidecartest.PrivacyClass, source string, why string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, refusal := range self.refusals {
		if refusal.Source == source {
			return
		}
	}
	self.refusals = append(self.refusals, &sidecartest.PrivacyFinding{
		Needle:     source,
		NeedleKind: computePrivacyNeedleRefused,
		Class:      class,
		Source:     source,
		Form:       why,
	})
}

// CC3 and CC4 of one broker as they stand.
func (self *ComputePrivacy) brokerItems(broker *Broker) []*sidecartest.PrivacyItem {
	items := []*sidecartest.PrivacyItem{}
	instances := []struct {
		name  string
		redis sidecar.Redis
	}{
		{name: "main", redis: broker.Redis()},
		{name: "{cmpa}", redis: broker.AdmissionsRedis()},
	}
	for _, instance := range instances {
		dump, ok := computePrivacyRedisDump(instance.redis)
		if !ok {
			self.refuse(sidecartest.PrivacyClassRedis, "redis "+instance.name, "the instance is no FakeRedis, so its keys were not read: T3's capture reads real stores")
			continue
		}
		for _, key := range slices.Sorted(maps.Keys(dump)) {
			items = append(items, &sidecartest.PrivacyItem{
				Class: sidecartest.PrivacyClassRedis,
				Name:  "redis " + instance.name + " " + key,
				Body:  append([]byte(key+"\x00"), dump[key]...),
			})
		}
	}
	if catalogVersions := broker.CatalogVersions(); catalogVersions != nil {
		versions, err := catalogVersions.Newest(context.Background(), self.settings.CatalogVersionReadCount)
		if err != nil {
			self.refuse(sidecartest.PrivacyClassPostgres, "compute_catalog_version", "the stand-in table did not answer: "+err.Error())
		}
		for _, version := range versions {
			items = append(items, computePrivacyCatalogItem(version))
		}
	}
	lines := &computePrivacyLines{}
	serviceLog := computeservice.NewLoggerComputeServiceLog(lines)
	for _, entry := range broker.ServiceLog().Lines() {
		serviceLog.Write(entry)
	}
	for _, line := range lines.all() {
		items = append(items, &sidecartest.PrivacyItem{Class: sidecartest.PrivacyClassLog, Name: computePrivacyServiceLogSource, Body: []byte(line)})
	}
	for _, line := range broker.Metrics().Dump() {
		items = append(items, &sidecartest.PrivacyItem{Class: sidecartest.PrivacyClassMetric, Name: "compute metric", Body: []byte(line)})
	}
	return items
}

// One catalog version's row as the table keeps it: the answer's bytes and the exposures beside its number.
func computePrivacyCatalogItem(version *computeservice.ComputeCatalogVersion) *sidecartest.PrivacyItem {
	body := &bytes.Buffer{}
	fmt.Fprintf(body, "version %d published %s\n", version.Version, version.PublishedTime.UTC().Format("2006-01-02T15:04:05Z"))
	if version.Answer != nil {
		if answer, err := proto.Marshal(version.Answer); err == nil {
			body.Write(answer)
			body.WriteByte('\n')
		}
	}
	if exposures, err := json.Marshal(version.Exposures); err == nil {
		body.Write(exposures)
	}
	return &sidecartest.PrivacyItem{
		Class: sidecartest.PrivacyClassPostgres,
		Name:  fmt.Sprintf("compute_catalog_version %d", version.Version),
		Body:  body.Bytes(),
	}
}

// Every finding of both captures, and every store the harness could not read. Zero is the pass.
func (self *ComputePrivacy) Scan() []*sidecartest.PrivacyFinding {
	findings := self.capture.Scan()
	findings = append(findings, self.kept.Scan()...)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append(findings, self.refusals...)
}

// How many items of class the capture over CC1 to CC4 holds now; a bare point counts every class under it.
func (self *ComputePrivacy) ItemCount(class sidecartest.PrivacyClass) int {
	return self.capture.ItemCount(class)
}

// Every key the attached brokers' Redis instances hold, both instances, sorted; an instance that is no FakeRedis is
// an error, which is no pass.
func (self *ComputePrivacy) redisKeys() ([]string, error) {
	keys := []string{}
	for _, broker := range self.attached() {
		for _, redis := range []sidecar.Redis{broker.Redis(), broker.AdmissionsRedis()} {
			dump, ok := computePrivacyRedisDump(redis)
			if !ok {
				return nil, errors.New("a broker's Redis is no FakeRedis, so its keys cannot be read here")
			}
			for key := range dump {
				keys = append(keys, key)
			}
		}
	}
	slices.Sort(keys)
	return slices.Compact(keys), nil
}

// D-CSRV-2 over the attached brokers' stores: every key is of a family of the settings' rows and of nothing else, and
// I-18's guard (sidecartest.SchemaGuard.CheckStores) finds no family outside every row. Each finding names the key.
func (self *ComputePrivacy) CheckStores(ctx context.Context) ([]string, error) {
	keys, err := self.redisKeys()
	if err != nil {
		return nil, err
	}
	findings := []string{}
	if len(keys) == 0 {
		return findings, nil
	}
	guard, err := sidecartest.LoadSchemaGuard()
	if err != nil {
		return nil, err
	}
	guardFindings, err := guard.CheckStores(ctx, &sidecartest.SchemaGuardStores{RedisKeys: keys})
	if err != nil {
		return nil, err
	}
	findings = append(findings, guardFindings...)
	list, err := sidecartest.LoadMetadataList()
	if err != nil {
		return nil, err
	}
	allowed := []sidecartest.MetadataFamily{}
	for _, rowId := range self.settings.RowIds {
		row := list.Row(rowId)
		if row == nil || !row.Live() {
			findings = append(findings, fmt.Sprintf("%s, a row compute may keep, is no live row of metadata_list.yml", rowId))
			continue
		}
		allowed = append(allowed, row.Families()...)
	}
	for _, key := range keys {
		family := sidecartest.MetadataRedisFamily(key)
		if !slices.Contains(allowed, family) {
			findings = append(findings, fmt.Sprintf("redis key %s is of family %s, which none of %s names (D-CSRV-2)", key, family.Name, strings.Join(self.settings.RowIds, ", ")))
		}
	}
	return findings, nil
}

// compute-11's rule: its counts carry no network, so every network, sidecar, member and client id the attached
// brokers know, in any encoding, in a {cmpo} key or value, or in an outcome source an area added, is a finding.
func (self *ComputePrivacy) CheckOutcomeCounts() []*sidecartest.PrivacyFinding {
	outcomes := sidecartest.NewPrivacyCapture()
	brokers := self.attached()
	for _, broker := range brokers {
		for _, network := range broker.Networks() {
			outcomes.Forbid("network "+network.Label, network.NetworkId[:])
		}
		for _, testSidecar := range broker.Sidecars() {
			outcomes.Forbid("sidecar "+testSidecar.Label, testSidecar.SidecarId[:])
			outcomes.Forbid("client "+testSidecar.Label, testSidecar.ClientId[:])
			if testSidecar.MemberId != (sidecar.Id{}) {
				outcomes.Forbid("member of "+testSidecar.Label, testSidecar.MemberId[:])
			}
		}
	}
	outcomeFamily := sidecartest.MetadataRedisFamily(computeservice.ComputeSearchOutcomesRedisKey())
	for _, broker := range brokers {
		for _, redis := range []sidecar.Redis{broker.Redis(), broker.AdmissionsRedis()} {
			dump, ok := computePrivacyRedisDump(redis)
			if !ok {
				continue
			}
			for key, value := range dump {
				if sidecartest.MetadataRedisFamily(key) != outcomeFamily {
					continue
				}
				outcomes.Add(sidecartest.PrivacyClassRedis, "redis "+key, append([]byte(key+"\x00"), value...))
			}
		}
	}
	self.stateLock.Lock()
	sources := slices.Clone(self.outcomeSources)
	self.stateLock.Unlock()
	for _, source := range sources {
		outcomes.AddSource(source)
	}
	return outcomes.Scan()
}

// A finding for each cache salt shared by independent runs, naming the runs that sent it (QD-1653).
func (self *ComputePrivacy) CheckCacheSalts() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	findings := []string{}
	for _, line := range slices.Sorted(maps.Keys(self.saltLineUses)) {
		uses := self.saltLineUses[line]
		if len(uses) < 2 || !slices.ContainsFunc(uses[1:], func(use computeCacheSaltUse) bool {
			return use.firstRunId != uses[0].firstRunId
		}) {
			continue
		}
		names := []string{}
		for _, use := range uses {
			names = append(names, use.runId.String())
		}
		findings = append(findings, "independent runs "+strings.Join(names, " and ")+" send one cache salt")
	}
	return findings
}

// Every service log line of a route the design flags NoLog, which leaves none at all: the search authorize route
// (§21.5, §14.2's Logs row). Each finding names the route and the line's request id.
func (self *ComputePrivacy) CheckNoLogRoutes() []string {
	findings := []string{}
	for _, broker := range self.attached() {
		noLogRoutes := []string{}
		for _, route := range broker.Engine().Routes() {
			if route.NoLog {
				noLogRoutes = append(noLogRoutes, route.Name)
			}
		}
		for _, line := range broker.ServiceLog().Lines() {
			if slices.Contains(noLogRoutes, line.Route) {
				findings = append(findings, fmt.Sprintf("the service log holds a line for %s, which leaves none (request %s)", line.Route, sidecar.EvsKeyId(line.RequestId)))
			}
		}
	}
	return findings
}

// Fails t for every finding: the scan, D-CSRV-2's stores, compute-11's counts, the routes that leave no line and the
// salts two runs share, each prefixed with name; and for a scan that read no CC1 or CC4 item at all, which has not
// looked.
func (self *ComputePrivacy) Require(t testing.TB, name string) {
	t.Helper()
	for _, finding := range self.Scan() {
		t.Errorf("%s: %s", name, finding)
	}
	findings, err := self.CheckStores(t.Context())
	if err != nil {
		t.Errorf("%s: the stores: %v", name, err)
	}
	for _, finding := range findings {
		t.Errorf("%s: %s", name, finding)
	}
	for _, finding := range self.CheckOutcomeCounts() {
		t.Errorf("%s: compute-11: %s", name, finding)
	}
	for _, finding := range self.CheckNoLogRoutes() {
		t.Errorf("%s: %s", name, finding)
	}
	for _, finding := range self.CheckCacheSalts() {
		t.Errorf("%s: %s", name, finding)
	}
	if self.ItemCount("CC1") == 0 || self.ItemCount("CC4") == 0 {
		t.Errorf("%s: the scan read %d CC1 and %d CC4 items, so it has not looked", name, self.ItemCount("CC1"), self.ItemCount("CC4"))
	}
}

// One area's flow under the harness: a call, a search, an enclave.
type ComputePrivacyScenario struct {
	// Names the flow in every failure.
	Name string
	// The settings. Nil takes DefaultComputePrivacySettings.
	Settings *ComputePrivacySettings
	// The broker's args beyond the harness's own Log and WrapHandler. Nil takes none.
	BrokerArgs *BrokerArgs
	// Runs the flow against broker: plants its canaries and values through privacy, drives the routes, and adds any
	// store of its own the servers keep (AddKeptSource, AddOutcomeSource). It fails t for what its own flow requires.
	Run func(t testing.TB, privacy *ComputePrivacy, broker *Broker)
}

// Runs scenario on T2 under a fresh harness: the broker built and stopped at t's end, the flow run, then every finding
// failing t (Require). Answers the harness for a test's further asserts.
func RunComputePrivacyScenario(t testing.TB, scenario *ComputePrivacyScenario) *ComputePrivacy {
	t.Helper()
	privacy := NewComputePrivacy(scenario.Settings)
	broker, err := privacy.NewBroker(scenario.BrokerArgs)
	if err != nil {
		t.Fatalf("%s: the broker: %v", scenario.Name, err)
	}
	t.Cleanup(broker.Stop)
	if broker.Tier() != BrokerTierT2 {
		t.Fatalf("%s: a privacy scenario runs on T2, and the broker is %s", scenario.Name, broker.Tier())
	}
	scenario.Run(t, privacy, broker)
	privacy.Require(t, scenario.Name)
	return privacy
}

// CC1 for a compute engine's handler: every request and response through the capture's WrapHandler, which passes a
// stream's flushes on, and for a route that hijacks its connection, which that wrapper cannot, the request's head
// and every byte relayed both ways from the hijack on, captured at the relay.
func (self *ComputePrivacy) WrapHandler(engine *computeservice.ComputeEngine, handler http.Handler) http.Handler {
	hijacking := http.NewServeMux()
	hijackCount := 0
	for _, route := range engine.Routes() {
		if route.Hijacks {
			hijacking.HandleFunc(route.Name, func(http.ResponseWriter, *http.Request) {})
			hijackCount += 1
		}
	}
	wrapped := self.capture.WrapHandler(computePrivacyEngineName, handler)
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if 0 < hijackCount {
			if _, pattern := hijacking.Handler(request); pattern != "" {
				head := &bytes.Buffer{}
				fmt.Fprintf(head, "%s %s\n", request.Method, request.URL.RequestURI())
				request.Header.Write(head)
				self.capture.Add(sidecartest.PrivacyClassHandler, computePrivacyEngineName+" relay request head", head.Bytes())
				handler.ServeHTTP(&computePrivacyHijackWriter{ResponseWriter: writer, privacy: self}, request)
				return
			}
		}
		wrapped.ServeHTTP(writer, request)
	})
}

// A relayed connection's bytes, both ways.
type computePrivacyRelay struct {
	net.Conn

	stateLock sync.Mutex
	// what the device sent through the relay
	input bytes.Buffer
	// what the relay sent the device
	output bytes.Buffer
}

func (self *computePrivacyRelay) Read(buffer []byte) (int, error) {
	n, err := self.Conn.Read(buffer)
	self.recordInput(buffer[:n])
	return n, err
}

func (self *computePrivacyRelay) Write(data []byte) (int, error) {
	n, err := self.Conn.Write(data)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.output.Write(data[:n])
	}()
	return n, err
}

func (self *computePrivacyRelay) recordInput(data []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.input.Write(data)
}

func (self *computePrivacyRelay) items() []*sidecartest.PrivacyItem {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return []*sidecartest.PrivacyItem{
		{Class: sidecartest.PrivacyClassHandler, Name: computePrivacyEngineName + " relay input", Body: bytes.Clone(self.input.Bytes())},
		{Class: sidecartest.PrivacyClassHandler, Name: computePrivacyEngineName + " relay output", Body: bytes.Clone(self.output.Bytes())},
	}
}

// The writer a hijacking route's request answers through: its Hijack hands the handler the connection wrapped as a
// relay the capture reads. Everything else forwards.
type computePrivacyHijackWriter struct {
	http.ResponseWriter
	privacy *ComputePrivacy
}

// The writer underneath, for http.ResponseController.
func (self *computePrivacyHijackWriter) Unwrap() http.ResponseWriter {
	return self.ResponseWriter
}

func (self *computePrivacyHijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, readWriter, err := http.NewResponseController(self.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	relay := &computePrivacyRelay{Conn: conn}
	// what the server read past the request's head is the device's too, read through the relay's reader first
	prefix, _ := readWriter.Reader.Peek(readWriter.Reader.Buffered())
	prefix = bytes.Clone(prefix)
	relay.recordInput(prefix)
	reader := bufio.NewReader(io.MultiReader(bytes.NewReader(prefix), relay))
	self.privacy.addRelay(relay)
	return relay, bufio.NewReadWriter(reader, bufio.NewWriter(relay)), nil
}

// Reads relay's bytes at each scan.
func (self *ComputePrivacy) addRelay(relay *computePrivacyRelay) {
	self.capture.AddSource(relay.items)
}

// A Logger into both captures, every level on.
type computePrivacyLogger struct {
	privacy *ComputePrivacy
	source  string
}

func (self *computePrivacyLogger) Info(args ...any) {
	self.privacy.addLine(self.source, fmt.Sprint(args...))
}

func (self *computePrivacyLogger) Infof(format string, args ...any) {
	self.privacy.addLine(self.source, fmt.Sprintf(format, args...))
}

func (self *computePrivacyLogger) Warningf(format string, args ...any) {
	self.privacy.addLine(self.source, fmt.Sprintf(format, args...))
}

func (self *computePrivacyLogger) Errorf(format string, args ...any) {
	self.privacy.addLine(self.source, fmt.Sprintf(format, args...))
}

// Every level is on: a line a host keeps off still must not hold what it must not.
func (self *computePrivacyLogger) V(level int32) sidecar.Verbose {
	return &computePrivacyVerbose{logger: self}
}

type computePrivacyVerbose struct {
	logger *computePrivacyLogger
}

func (self *computePrivacyVerbose) Enabled() bool {
	return true
}

func (self *computePrivacyVerbose) Info(args ...any) {
	self.logger.Info(args...)
}

func (self *computePrivacyVerbose) Infof(format string, args ...any) {
	self.logger.Infof(format, args...)
}

// The lines a Logger was given, in order, which the service log's production renderer writes into.
type computePrivacyLines struct {
	stateLock sync.Mutex
	lines     []string
}

func (self *computePrivacyLines) add(line string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lines = append(self.lines, line)
}

func (self *computePrivacyLines) all() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.lines)
}

func (self *computePrivacyLines) Info(args ...any) {
	self.add(fmt.Sprint(args...))
}

func (self *computePrivacyLines) Infof(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}

func (self *computePrivacyLines) Warningf(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}

func (self *computePrivacyLines) Errorf(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}

func (self *computePrivacyLines) V(level int32) sidecar.Verbose {
	return &computePrivacyLinesVerbose{lines: self}
}

type computePrivacyLinesVerbose struct {
	lines *computePrivacyLines
}

func (self *computePrivacyLinesVerbose) Enabled() bool {
	return true
}

func (self *computePrivacyLinesVerbose) Info(args ...any) {
	self.lines.Info(args...)
}

func (self *computePrivacyLinesVerbose) Infof(format string, args ...any) {
	self.lines.Infof(format, args...)
}
