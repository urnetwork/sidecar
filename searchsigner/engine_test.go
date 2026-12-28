package searchsigner

// The signer's start and its separation (SRCH-M13-03; DESIGN-COMPUTE §21.5, §14.2, §14.4, compute-10): it refuses a
// Redis that keeps anything and keys that do not read, holds no network anywhere, writes no line per authorization,
// and keeps refusing an issued nonce across a lost ticket map.

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A Redis with snapshots or an append-only file, or one whose persistence the host cannot say, and the signer does
// not start: the ticket map must keep nothing.
func TestSearchSignerRefusesPersistentRedis(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	host := func(persistence func(ctx context.Context) (*SearchSignerRedisPersistence, error)) *SearchSignerHost {
		return &SearchSignerHost{
			SecretFile:       func(name string) ([]byte, error) { return append([]byte{}, world.keysFile...), nil },
			Redis:            world.redis,
			RedisPersistence: persistence,
			testStore:        world.store,
		}
	}
	for _, persistence := range []*SearchSignerRedisPersistence{{Snapshots: true}, {AppendOnly: true}, {Snapshots: true, AppendOnly: true}} {
		answer := persistence
		_, err := NewSearchSigner(world.ctx, host(func(ctx context.Context) (*SearchSignerRedisPersistence, error) { return answer, nil }), world.settings)
		if err == nil {
			t.Fatalf("started on a Redis keeping %+v", *persistence)
		}
	}
	if _, err := NewSearchSigner(world.ctx, host(func(ctx context.Context) (*SearchSignerRedisPersistence, error) {
		return nil, errors.New("CONFIG GET did not answer")
	}), world.settings); err == nil {
		t.Fatal("started on a Redis whose persistence the host could not read")
	}
	if _, err := NewSearchSigner(world.ctx, host(nil), world.settings); err == nil {
		t.Fatal("started with no persistence reader")
	}
	if _, err := NewSearchSigner(world.ctx, host(func(ctx context.Context) (*SearchSignerRedisPersistence, error) {
		return &SearchSignerRedisPersistence{}, nil
	}), world.settings); err != nil {
		t.Fatalf("refused a Redis that keeps nothing: %v", err)
	}
}

// The keys' file: absent, not the mapping, a key not lowercase hex or not a key, and the signer does not start;
// nothing of the file in the error.
func TestSearchSignerRefusesBadKeys(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	signerBytes, err := world.signerKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	payerHex := hex.EncodeToString(world.payerKey.Serialize())
	signerHex := hex.EncodeToString(signerBytes)
	for _, file := range []string{
		"",
		"payer_key: [\n",
		"payer_key: " + payerHex + "\n",
		"payer_key: " + strings.ToUpper(payerHex) + "\nsigner_key: " + signerHex + "\n",
		"payer_key: " + payerHex[:62] + "\nsigner_key: " + signerHex + "\n",
		"payer_key: " + strings.Repeat("0", 64) + "\nsigner_key: " + signerHex + "\n",
		"payer_key: " + payerHex + "\nsigner_key: " + signerHex[:10] + "\n",
		"payer_key: " + payerHex + "\nsigner_key: " + signerHex + "\nextra: 1\n",
	} {
		contents := file
		_, err := NewSearchSigner(world.ctx, &SearchSignerHost{
			SecretFile: func(name string) ([]byte, error) { return []byte(contents), nil },
			Redis:      world.redis,
			RedisPersistence: func(ctx context.Context) (*SearchSignerRedisPersistence, error) {
				return &SearchSignerRedisPersistence{}, nil
			},
			testStore: world.store,
		}, world.settings)
		if err == nil {
			t.Fatalf("started on keys %q", contents)
		}
		if strings.Contains(err.Error(), payerHex[:16]) || strings.Contains(err.Error(), signerHex[:16]) {
			t.Fatal("the error quotes a key")
		}
	}
}

// The signer learns no network, sidecar or agent: its API carries none, and after signing, settling a report and
// answering, no store, Redis value, log line or metric holds the payee or nonce but where §21.5 keeps them (the payee
// in its Redis alone until the answer, the nonce in MG-S1 and its Redis), and no line is logged per authorization.
func TestSearchSignerNoNetworkAnywhere(t *testing.T) {
	forbidden := regexp.MustCompile(`network|sidecar|agent|member|client|user`)
	for _, message := range []protoreflect.ProtoMessage{
		&protocol.SearchSignRequest{}, &protocol.SearchSignResponse{}, &protocol.SearchSignerReport{},
		&protocol.SearchSignerAnswer{}, &protocol.SearchSignerDay{}, &protocol.SearchSignerDayRequest{},
	} {
		fields := message.ProtoReflect().Descriptor().Fields()
		for i := 0; i < fields.Len(); i++ {
			if forbidden.MatchString(string(fields.Get(i).Name())) {
				t.Fatalf("%s carries %s", message.ProtoReflect().Descriptor().Name(), fields.Get(i).Name())
			}
		}
	}

	world := newTestSearchSignerWorld(t, nil)
	payTo := testSearchSignerAddress("payee")
	nonces := [][]byte{}
	for _, label := range []string{"one", "two", "three"} {
		nonce := testSearchSignerNonce(label)
		nonces = append(nonces, nonce)
		sealed, key := world.seal(payTo, nonce, 10_000)
		world.mustSign(testSearchSignerTicket(label), 10_000, sealed, key)
	}
	if lines := world.log.Lines(); len(lines) != 0 {
		t.Fatalf("signing logged %q", lines)
	}
	for _, nonce := range nonces {
		if world.leaks(nonce) {
			t.Fatal("a nonce reached a log line or a metric")
		}
	}
	if world.leaks(payTo[:]) {
		t.Fatal("the payee reached a log line or a metric")
	}
	for key, value := range world.redis.Dump() {
		if !strings.HasPrefix(key, searchSignerNonceKeyPrefix) && !strings.HasPrefix(key, searchSignerTicketKeyPrefix) {
			t.Fatalf("the signer's Redis holds %s, outside its families", key)
		}
		if strings.HasPrefix(key, searchSignerTicketKeyPrefix) && bytes.Contains(value, payTo[:]) {
			t.Fatal("a ticket's entry holds the payee")
		}
	}
	world.store.stateLock.Lock()
	for _, row := range world.store.nonces {
		if bytes.Contains(row.nonce, payTo[:]) {
			t.Fatal("MG-S1 holds the payee")
		}
	}
	world.store.stateLock.Unlock()

	// each authorization lapses, is reported and answered: its ticket map goes, and the payee with it
	world.store.stateLock.Lock()
	for _, row := range world.store.nonces {
		row.outcome, row.finalBlock = searchSignerOutcomeLapsed, 1
	}
	world.store.stateLock.Unlock()
	reports, err := world.signer.Reports(world.ctx)
	if err != nil || len(reports.GetReports()) != 3 {
		t.Fatalf("reported %d (%v), want 3", len(reports.GetReports()), err)
	}
	answers := &protocol.SearchSignerAnswers{}
	for _, report := range reports.GetReports() {
		answers.Answers = append(answers.Answers, &protocol.SearchSignerAnswer{Ticket: report.GetTicket(), Answer: protocol.SearchReportAnswer_SEARCH_REPORT_ANSWER_RELEASED})
	}
	if err := world.signer.Answer(world.ctx, answers); err != nil {
		t.Fatal(err)
	}
	if dump := world.redis.Dump(); len(dump) != 0 {
		t.Fatalf("the ticket map outlived its answers: %d keys", len(dump))
	}
	if lines := world.log.Lines(); len(lines) != 0 {
		t.Fatalf("reports and answers logged %q", lines)
	}
}

// The signer's Redis flushed, as a failover loses it: an issued nonce still refuses reuse, under its own ticket or
// another, from MG-S1, and nothing alarms.
func TestSearchSignerFailoverKeepsNonces(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	payTo := testSearchSignerAddress("payee")
	nonce := testSearchSignerNonce("one")
	sealed, key := world.seal(payTo, nonce, 10_000)
	world.mustSign(testSearchSignerTicket("one"), 10_000, sealed, key)
	world.redis.LoseEverything()

	for _, ticket := range [][]byte{testSearchSignerTicket("one"), testSearchSignerTicket("two")} {
		response, err := world.sign(ticket, 10_000, sealed)
		requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_NONCE_REUSED)
	}
	if dump := world.metrics.Dump(); 0 < len(dump) {
		for _, line := range dump {
			if strings.HasPrefix(line, "urnetwork_compute_alarms_total") {
				t.Fatalf("a failover alarmed: %s", line)
			}
		}
	}
	// a fresh nonce signs as ever
	fresh, freshKey := world.seal(payTo, testSearchSignerNonce("two"), 10_000)
	world.mustSign(testSearchSignerTicket("three"), 10_000, fresh, freshKey)
}

// A Redis that drops nothing.
type testSearchSignerKeepingRedis struct {
	sidecar.Redis
}

func (self *testSearchSignerKeepingRedis) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	return false, errors.New("the signer's Redis does not answer")
}

// Each fault of the signer's stores alarms as what it costs. A ticket's map that was not dropped ends at its ttl, which
// a warning says; a stop that was not written pages, since a restart would lose it; and an out-of-band settlement whose
// ticket is gone names no network for the sanctions record, the broker's own kind for that.
func TestSearchSignerAlarmsAFaultAsWhatItCosts(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	raised := map[string]float64{}
	require := func(what string, kind string) {
		t.Helper()
		if 0 < len(kind) {
			raised[kind] += 1
		}
		for _, kind := range []string{SearchSignerAlarmTicket, SearchSignerAlarmStore, SearchSignerAlarmReport, SearchSignerAlarmOutOfBandUnknown} {
			if count := world.metrics.Value("urnetwork_compute_alarms_total", kind); count != raised[kind] {
				t.Errorf("%s: %s alarmed %v times, want %v", what, kind, count, raised[kind])
			}
		}
	}
	// the authorization of label reaches its outcome, and the broker's answer to the signer's report of it
	conclude := func(label string, outcome searchSignerOutcome) {
		t.Helper()
		world.store.stateLock.Lock()
		row := world.store.nonces[hex.EncodeToString(testSearchSignerNonce(label))]
		row.outcome, row.finalBlock = outcome, 1
		world.store.stateLock.Unlock()
		reports, err := world.signer.Reports(world.ctx)
		if err != nil {
			t.Fatal(err)
		}
		answers := &protocol.SearchSignerAnswers{}
		for _, report := range reports.GetReports() {
			answers.Answers = append(answers.Answers, &protocol.SearchSignerAnswer{Ticket: report.GetTicket(), Answer: protocol.SearchReportAnswer_SEARCH_REPORT_ANSWER_RELEASED})
		}
		if err := world.signer.Answer(world.ctx, answers); err != nil {
			t.Fatal(err)
		}
	}
	for _, label := range []string{"kept", "lost"} {
		sealed, key := world.seal(testSearchSignerAddress("payee"), testSearchSignerNonce(label), 10_000)
		world.mustSign(testSearchSignerTicket(label), 10_000, sealed, key)
	}
	require("two searches", "")

	redis := world.signer.tickets.redis
	world.signer.tickets.redis = &testSearchSignerKeepingRedis{Redis: redis}
	conclude("kept", searchSignerOutcomeLapsed)
	require("an answered ticket that was not dropped", SearchSignerAlarmTicket)
	// at the day's cap an authorization is refused, and so is the drop of its claim
	dayMaxCount := world.signer.settings.DayMaxCount
	world.signer.settings.DayMaxCount = 1
	sealed, _ := world.seal(testSearchSignerAddress("payee"), testSearchSignerNonce("refused"), 10_000)
	response, err := world.sign(testSearchSignerTicket("refused"), 10_000, sealed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_DAY_CAP)
	require("a refused ticket that was not dropped", SearchSignerAlarmTicket)
	world.signer.settings.DayMaxCount = dayMaxCount
	world.signer.tickets.redis = redis

	world.redis.LoseEverything()
	conclude("lost", searchSignerOutcomeOutOfBand)
	require("an out-of-band settlement with no ticket", SearchSignerAlarmOutOfBandUnknown)

	world.store.stateLock.Lock()
	world.store.failing = errors.New("the database does not answer")
	world.store.stateLock.Unlock()
	world.signer.raiseStop(world.ctx, searchSignerStopForeignTransfer, &searchSignerPosition{blockNumber: 7})
	require("a stop that was not written", SearchSignerAlarmStore)
}

// A store that cannot say signs nothing, answers an error and keeps the claim for a retry, which then issues once.
func TestSearchSignerStoreFailureSignsNothing(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	payTo := testSearchSignerAddress("payee")
	nonce := testSearchSignerNonce("one")
	sealed, key := world.seal(payTo, nonce, 10_000)
	world.store.stateLock.Lock()
	world.store.failing = errors.New("the database does not answer")
	world.store.stateLock.Unlock()
	response, err := world.sign(testSearchSignerTicket("one"), 10_000, sealed)
	if err == nil || response != nil {
		t.Fatalf("a failing store answered %v %v", response, err)
	}
	world.store.stateLock.Lock()
	world.store.failing = nil
	world.store.stateLock.Unlock()
	world.mustSign(testSearchSignerTicket("one"), 10_000, sealed, key)
	if world.store.NonceCount() != 1 {
		t.Fatalf("%d nonces, want 1", world.store.NonceCount())
	}
}

// MG-S1: every step an additive statement with an id, the six tables §14.4 names, and no column naming a network,
// sidecar, agent, payee or ticket.
func TestSearchSignerMigrationsAreMgS1(t *testing.T) {
	migrations := SearchSignerMigrations()
	ids := map[string]bool{}
	tables := []string{}
	created := regexp.MustCompile(`CREATE TABLE (\w+)`)
	for _, migration := range migrations {
		if err := migration.Validate(); err != nil || migration.Code != nil {
			t.Fatalf("step %s is not a statement: %v", migration.Id, err)
		}
		if ids[migration.Id] {
			t.Fatalf("step %s twice", migration.Id)
		}
		ids[migration.Id] = true
		upper := strings.ToUpper(migration.Sql)
		for _, destructive := range []string{"DROP ", "ALTER ", "DELETE ", "TRUNCATE "} {
			if strings.Contains(upper, destructive) {
				t.Fatalf("step %s is not additive", migration.Id)
			}
		}
		for _, word := range []string{"network", "sidecar", "agent", "payee", "ticket"} {
			// payee_named says whether the payee was one of its engine's own addresses, and not which
			if strings.Contains(strings.Replace(strings.ToLower(migration.Sql), "payee_named boolean not null", "", 1), word) {
				t.Fatalf("step %s names %s", migration.Id, word)
			}
		}
		if match := created.FindStringSubmatch(migration.Sql); match != nil {
			tables = append(tables, match[1])
		}
	}
	want := []string{"search_signer_nonce", "search_signer_day", "search_signer_engine_day", "search_signer_cursor", "search_signer_facilitator", "search_signer_screen", "search_signer_operator_stop", "search_signer_float"}
	if strings.Join(tables, ",") != strings.Join(want, ",") {
		t.Fatalf("MG-S1 creates %v, want %v", tables, want)
	}
}

// SRCH-M13-04's two jobs are registered in the engine's runner by §14.5's names, each running its pass.
func TestSearchSignerJobs(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	for _, name := range []string{SearchSignerJobSettle, SearchSignerJobWatch} {
		if searchSignerJobRuns[name] == nil {
			t.Fatalf("%s is not registered", name)
		}
	}
	// with no Base source no block is final: the pass fails closed
	if err := searchSignerJobRuns[SearchSignerJobSettle](world.ctx, world.signer); !errors.Is(err, ErrSearchBaseSources) {
		t.Fatalf("a settle pass with no source answered %v", err)
	}
}

// The settings refuse what no signer could run under.
func TestSearchSignerSettingsValidate(t *testing.T) {
	if err := DefaultSearchSignerSettings().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(settings *SearchSignerSettings){
		func(settings *SearchSignerSettings) { settings.RateWindowCount = 0 },
		func(settings *SearchSignerSettings) { settings.DayMaxCount = 0 },
		func(settings *SearchSignerSettings) { settings.MaxUnsettledValue = 0 },
		func(settings *SearchSignerSettings) { settings.UnsettledPageBasisPoints = 10_001 },
		func(settings *SearchSignerSettings) { settings.AgreeingSourceCount = 1 },
		func(settings *SearchSignerSettings) { settings.TicketTtl = 0 },
		func(settings *SearchSignerSettings) { settings.WebSearch = &sidecar.WebSearchSettings{} },
	} {
		settings := DefaultSearchSignerSettings()
		change(settings)
		if settings.Validate() == nil {
			t.Fatalf("settings %+v validated", settings)
		}
	}
	world := newTestSearchSignerWorld(t, nil)
	settings := DefaultSearchSignerSettings()
	settings.AgreeingSourceCount = 1
	if _, err := NewSearchSigner(world.ctx, &SearchSignerHost{Redis: world.redis, testStore: world.store}, settings); err == nil {
		t.Fatal("started under settings that do not validate")
	}
}
