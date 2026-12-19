//go:build !js && !sidecar_http && !ios_extension

// Exercise the local reader with synthetic ACL state, rotated drop keys,
// encrypted daily reports and an isolated API transport.
package sidecar

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hpke"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// One controlled page and its corresponding checked TXT record.
type guidedTestApi struct {
	*mailClientTestApi
	data   *MailRecords
	page   *mailGuidedPage
	next   *mailGuidedPage
	sent   int
	during func()
}

// No refresh, change or provider call is needed for this review.
func (self *guidedTestApi) GetMailRecords(ctx context.Context, check bool) (*MailRecords, error) {
	if check {
		return nil, ErrMailRecordsApproval
	}
	return self.data, nil
}

// Return the exact next page only while the captured authority stands.
func (self *guidedTestApi) mailGuidedReports(ctx context.Context, since int64, cursor string, limit int64, allowed func() bool) (*mailGuidedPage, error) {
	self.sent++
	if !allowed() || since <= 0 || limit <= 0 {
		return nil, ErrMailRecordsApproval
	}
	if self.during != nil {
		self.during()
	}
	if cursor == "" {
		return self.page, nil
	}
	if cursor == "second" {
		return self.next, nil
	}
	return nil, ErrMailRecordsApproval
}

// Reproduce rotation without requesting a new generation.
type guidedTestKeys struct {
	GkmClient
	newest   *EvsRepoKey
	previous *EvsRepoKey
}

// The second generation serves new reports.
func (self *guidedTestKeys) CurrentRepoKey(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	if self.newest == nil || self.newest.RepoId() != repoId {
		return nil, ErrGkmKeyMissing
	}
	return self.newest, nil
}

// The first generation is available only while the reader holds it.
func (self *guidedTestKeys) RepoKey(ctx context.Context, repoId Id, generation uint64) (*EvsRepoKey, error) {
	if self.previous == nil || self.previous.Generation() != generation || self.previous.RepoId() != repoId {
		return nil, ErrGkmKeyMissing
	}
	return self.previous, nil
}

// Keep all dates independent of wall-clock midnight and the test runtime.
type guidedTestClock struct {
	Clock
	at time.Time
}

// One controlled moment throughout a review.
func (self *guidedTestClock) Now() time.Time { return self.at }

// Generate a single day of reports where each source needs one aligned
// mechanism. The last source is absent from the platform's counters.
func guidedTestXml(id, level string, day time.Time) string {
	return fmt.Sprintf("<feedback><report_metadata><report_id>%s</report_id><date_range><begin>%d</begin><end>%d</end></date_range></report_metadata>"+
		"<policy_published><domain>shop.example</domain><adkim>s</adkim><p>%s</p></policy_published>"+
		"<record><row><source_ip>192.0.2.5</source_ip><count>4</count><policy_evaluated><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>shop.example</header_from></identifiers></record>"+
		"<record><row><source_ip>2001:db8::8</source_ip><count>1</count><policy_evaluated><dkim>fail</dkim><spf>pass</spf></policy_evaluated></row><identifiers><header_from>shop.example</header_from></identifiers></record></feedback>",
		id, day.Unix(), day.AddDate(0, 0, 1).Unix()-1, level)
}

// Seal a synthetic report under the same network, time and format as the
// intake. The separate intake test supplies a real fixture signature.
func guidedTestSeal(t testing.TB, key *EvsRepoKey, network Id, arrival time.Time, body string) []byte {
	t.Helper()
	private, err := key.DropKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	enc, sender, err := hpke.NewSender(private.PublicKey(), hpke.HKDFSHA256(), hpke.AES128GCM(), []byte(MailReportInfo))
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("DKIM-Signature: v=1; d=reporter.example; s=test\r\nContent-Type: application/xml\r\n\r\n" + body)
	sealed, err := sender.Seal(MailReportAad(network, arrival, true), raw)
	if err != nil {
		t.Fatal(err)
	}
	return append(append([]byte{MailReportVersion}, enc...), sealed...)
}

// Build a complete thirty-day window, with aggregate identities and
// sealed homes deliberately arriving on different pages.
func newGuidedTest(t *testing.T, level string) (*mailClientTestWorld, *guidedTestApi, *guidedTestKeys, *GuidedMailPolicyRequest) {
	t.Helper()
	world := newMailClientTestWorld(t)
	fixture := world.repos.fixture
	fixture.configRepo(world.device, world.member)
	world.repos.rebuild()
	mailbox, err := world.repos.repos(world.device).EnsureMailbox(t.Context(), world.member)
	if err != nil {
		t.Fatal(err)
	}
	repoId := mailbox.RepoId()
	client := world.client
	now := aclTestNow.UTC().Truncate(24 * time.Hour).Add(12 * time.Hour)
	client.clock = &guidedTestClock{Clock: client.clock, at: now}
	client.settings.Guided.CoverageSince = now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -30)
	world.api.status = &MailNetworkStatus{Enabled: true, VerifiedDomains: []string{"shop.example"}, MaySendFromCustomDomains: true}
	client.storageStateOverride = func() *SidecarStorageState { return &SidecarStorageState{Mode: string(StorageModeHosted)} }
	api := &guidedTestApi{mailClientTestApi: world.api, page: &mailGuidedPage{Cursor: "second"}, next: &mailGuidedPage{}}
	record := "v=DMARC1; p=" + level + "; adkim=s; sp=reject; np=reject; rua=mailto:policy@shop.example; x_1=keep"
	api.data = &MailRecords{Domains: []*MailDomain{{Domain: "shop.example", VerifiedSince: client.settings.Guided.CoverageSince.UnixMilli(), Kind: "custom", Prompt: "hidden", Checked: now.UnixMilli(), Records: []*MailRecord{{
		Owner: "_dmarc.shop.example.", Type: "TXT", State: "ok", Want: record, Have: record,
	}}}}}
	keys := &guidedTestKeys{newest: evsTestRepoKey(repoId, 2), previous: evsTestRepoKey(repoId, 1)}
	binding := *client.binding
	binding.Api = api
	binding.Gkm = keys
	if err := binding.Engine.Install(world.repos.state(), nil); err != nil {
		t.Fatal(err)
	}
	client.Bind(&binding)
	for index := 1; index <= 30; index++ {
		day := now.Truncate(24*time.Hour).AddDate(0, 0, -index)
		arrival := day.AddDate(0, 0, 1).Add(time.Minute)
		id := fmt.Sprintf("daily-%d", index)
		key := keys.newest
		if index > 15 {
			key = keys.previous
		}
		data := guidedTestSeal(t, key, client.networkId, arrival, guidedTestXml(id, level, day))
		api.page.Aggregates = append(api.page.Aggregates, &mailGuidedCount{Reporter: "reporter.example", ReportId: id, Kind: "dmarc", Day: day.UnixMilli(), Arrival: arrival.UnixMilli(), Domain: "shop.example", Messages: 4, Dkim: 4})
		api.next.Complaints = append(api.next.Complaints, &mailGuidedHome{ComplaintId: NewId().String(), Reporter: "reporter.example", Type: "rua", Arrival: arrival.UnixMilli(), Domain: "shop.example", Sealed: data})
	}
	return world, api, keys, &GuidedMailPolicyRequest{Network: client.networkId.String(), Domain: "shop.example"}
}

// Copy exactly one stronger policy. Preserve explicit tags and the user's
// reporting address without changing provider or management state.
func TestMailGuidedApproval(t *testing.T) {
	for _, sample := range []struct{ level, next string }{
		{level: "none", next: "quarantine"}, {level: "quarantine", next: "reject"},
	} {
		world, api, _, request := newGuidedTest(t, sample.level)
		api.page.Aggregates[0].Messages = 0
		api.page.Aggregates[0].Dkim = 0
		offer, err := world.client.GuidedMailPolicy(t.Context(), request)
		if err != nil || offer == nil || offer.Domain != request.Domain || offer.Current != sample.level || offer.Next != sample.next || offer.Record != "" || len(offer.Review) != 64 {
			t.Fatalf("%s unavailable after %d pages, %v", sample.level, api.sent, err)
		}
		request.Review = offer.Review
		approved, err := world.client.GuidedMailPolicy(t.Context(), request)
		expect := strings.Replace(api.data.Domains[0].Records[0].Have, "p="+sample.level, "p="+sample.next, 1)
		if err != nil || approved == nil || approved.Record != expect || approved.Review != "" || api.sent != 4 {
			t.Fatalf("unexpected approval at %s, %v", sample.level, err)
		}
		if _, err := world.client.GuidedMailPolicy(t.Context(), request); !errors.Is(err, ErrMailRecordsApproval) {
			t.Fatal("replayed approval", err)
		}
	}
}

// A missing day, a lost home, a failed external source or a mismatched
// identity withholds the whole offer. Counts alone can never prove safety.
func TestMailGuidedIncompleteReports(t *testing.T) {
	world, api, keys, request := newGuidedTest(t, "none")
	homes := api.next.Complaints
	counts := api.page.Aggregates
	good := *homes[0]
	check := func(name string) {
		t.Helper()
		got, err := world.client.GuidedMailPolicy(t.Context(), request)
		if err != nil || got == nil || *got != (GuidedMailPolicy{}) {
			t.Fatalf("%s received a suggestion", name)
		}
	}
	counts[0].Dkim = 3
	check("impossible platform counts")
	counts[0].Dkim = 4
	api.next.Complaints = homes[1:]
	check("missing home")
	api.page.Aggregates = counts[1:]
	check("missing day")
	api.next.Complaints = homes
	check("missing index")
	api.page.Aggregates = counts
	api.next.Cursor = "second"
	check("repeated cursor")
	api.next.Cursor = ""
	old := keys.previous
	keys.previous = nil
	check("rotation gap")
	keys.previous = old
	for _, sample := range []struct {
		label  string
		change func(*mailGuidedHome)
	}{
		{label: "wrong reporter", change: func(home *mailGuidedHome) { home.Reporter = "other.example" }},
		{label: "wrong arrival", change: func(home *mailGuidedHome) { home.Arrival++ }},
		{label: "truncation", change: func(home *mailGuidedHome) { home.Sealed = home.Sealed[:len(home.Sealed)-1] }},
		{label: "another domain", change: func(home *mailGuidedHome) { home.Domain = "other.example" }},
	} {
		sample.change(homes[0])
		check(sample.label)
		*homes[0] = good
	}
	day := time.UnixMilli(counts[0].Day).UTC()
	xml := guidedTestXml(counts[0].ReportId, "none", day)
	for _, sample := range []struct{ from, to string }{
		{from: "<spf>pass</spf>", to: "<spf>fail</spf>"},
		{from: "<count>1</count>", to: "<count>1</count><count>1</count>"},
		{from: "<p>none</p>", to: "<p>quarantine</p>"},
		{from: "<p>none</p>", to: "<p>none</p><aspf>s</aspf>"},
		{from: "<p>none</p>", to: "<p>none</p><pct>30</pct>"},
		{from: "</feedback>", to: "<hidden><record></record></hidden></feedback>"},
		{from: "<feedback>", to: "<!DOCTYPE feedback><feedback>"},
		{from: "daily-1", to: "conflict"},
		{from: "shop.example", to: "other.example"},
		{from: "<count>1</count>", to: "<count>0</count>"},
	} {
		homes[0].Sealed = guidedTestSeal(t, keys.newest, world.client.networkId, time.UnixMilli(good.Arrival), strings.Replace(xml, sample.from, sample.to, 1))
		check(sample.from)
	}
	*homes[0] = good
	api.next.Complaints = append(homes, homes[0])
	check("duplicate home")
	api.next.Complaints = homes
	api.page.Aggregates = append(counts, counts[0])
	check("duplicate identity")
}

// An offer cannot survive a policy edit, a membership change during
// pagination, a transition to Community, expiration or a changed target.
func TestMailGuidedCurrentAuthority(t *testing.T) {
	world, api, _, request := newGuidedTest(t, "none")
	client := world.client
	preview := func() {
		t.Helper()
		request.Review = ""
		offer, err := client.GuidedMailPolicy(t.Context(), request)
		if err != nil || offer == nil || offer.Review == "" {
			t.Fatal("missing review", err)
		}
		request.Review = offer.Review
	}
	refuse := func(name string) {
		t.Helper()
		if got, err := client.GuidedMailPolicy(t.Context(), request); got != nil || !errors.Is(err, ErrMailRecordsApproval) {
			t.Fatal(name, err)
		}
	}
	preview()
	row := api.data.Domains[0].Records[0]
	before := *row
	row.Have += "; fo=1"
	row.Want = row.Have
	refuse("changed TXT")
	*row = before
	refuse("consumed approval")
	preview()
	request.Domain = "other.example"
	refuse("different domain")
	request.Domain = "shop.example"
	preview()
	clock := client.clock.(*guidedTestClock)
	clock.at = clock.at.Add(client.settings.Guided.ReviewLifetime)
	refuse("expired review")
	api.data.Domains[0].Checked = clock.at.UnixMilli()
	preview()
	hosted := client.storageStateOverride
	client.storageStateOverride = func() *SidecarStorageState { return &SidecarStorageState{Mode: string(StorageModeIsland)} }
	refuse("Community")
	client.storageStateOverride = hosted
	preview()
	api.status.MaySendFromCustomDomains = false
	refuse("lost custom mail")
	api.status.MaySendFromCustomDomains = true
	preview()
	api.status.VerifiedDomains = nil
	refuse("lost verification")
	api.status.VerifiedDomains = []string{request.Domain}
	preview()
	api.data.Domains[0].VerifiedSince--
	refuse("changed ownership")
	preview()
	api.during = func() {
		api.during = nil
		cast := newAclStatementCast()
		testMailRecordRole(t, world, cast.fixture.view.Member(cast.member).GetRole())
	}
	refuse("lost admin")
}

// Verify exact wire units and URL encoding without credentials or a network.
func TestMailGuidedReportRequest(t *testing.T) {
	transport := answerWith(http.StatusOK, "{\"complaints\":[],\"aggregates\":[],\"cursor\":\"second\"}")
	api := newTestSidecarApi(t, transport)
	page, err := api.mailGuidedReports(t.Context(), 25000, "first/+&", 4096, func() bool { return true })
	if err != nil || page.Cursor != "second" {
		t.Fatal(err)
	}
	req, body := transport.onlyRequest(t)
	if req.Method != http.MethodGet || req.URL.Path != "/smtp/reports" || req.URL.Query().Get("cursor") != "first/+&" ||
		req.URL.Query().Get("since") != "25000" || len(body) > 0 || req.Header.Get("Authorization") != "Bearer "+testByJwt {
		t.Fatal("wrong route or identity")
	}
}

// An advisory check can only replace p. Normalized status fields do
// not authorize rewriting the customer's other tags or spelling.
func TestMailGuidedPolicyBounds(t *testing.T) {
	settings := DefaultMailGuidedSettings()
	now := aclTestNow
	txt := "v=DMARC1; P = NONE ; sp=reject; np=reject; adkim=s; rua=mailto:team@shop.example; x_1=yes;"
	row := &MailRecord{Owner: "_dmarc.shop.example.", Type: "TXT", State: "note", Reason: "monitor_policy",
		Have: txt, Want: "v=DMARC1; p=none; sp=reject; np=reject; adkim=s; rua=mailto:team@shop.example; x_1=yes"}
	entry := &MailDomain{Domain: "shop.example", VerifiedSince: settings.firstDay(now).UnixMilli(), Kind: "custom", Prompt: "hidden", Checked: now.UnixMilli(), Records: []*MailRecord{row}}
	data := &MailRecords{Domains: []*MailDomain{entry}}
	propose := func() *GuidedMailPolicy { return settings.proposal(data, entry.Domain, now) }
	if offer := propose(); offer == nil || offer.Record != strings.Replace(txt, "NONE", "quarantine", 1) {
		t.Fatal("changed a customer tag")
	}
	original := *row
	prior := *entry
	for index, change := range []func(){
		func() { entry.Checked = now.Add(-settings.RecordAge - time.Millisecond).UnixMilli() },
		func() { entry.Checked = now.Add(time.Millisecond).UnixMilli() },
		func() { entry.VerifiedSince++ },
		func() { entry.VerifiedSince = 0 },
		func() { entry.Departed = 1 },
		func() { entry.Management = "managed" },
		func() { entry.Management = "leaving" },
		func() { entry.Prompt = "ask_admin" },
		func() { entry.Records = append(entry.Records, row) },
		func() { row.State = "propagating" },
		func() { row.Type = "CNAME" },
		func() { row.Want = strings.Replace(row.Want, "p=none", "p=reject", 1) },
		func() { row.Have += "p=none"; row.Want = row.Have },
		func() { row.Have = strings.Replace(row.Have, "NONE", "reject", 1); row.Want = row.Have },
		func() { row.Have = strings.Replace(row.Have, "adkim=s", "adkim=r", 1); row.Want = row.Have },
		func() { row.Have += "pct=50"; row.Want = row.Have },
		func() { row.Have += "aspf=x"; row.Want = row.Have },
		func() { row.Have += "\n"; row.Want = row.Have },
	} {
		change()
		if propose() != nil {
			t.Fatalf("unsafe policy %d", index)
		}
		*entry = prior
		*row = original
	}
}

// A readable mailbox is a distinct requirement from the admin role.
func TestMailGuidedRequiresMailboxRead(t *testing.T) {
	world, api, _, request := newGuidedTest(t, "none")
	role := world.repos.fixture.view.Member(world.member).GetRole()
	repoId, found := world.repos.state().NetworkMailKeyRepo()
	if !found {
		t.Fatal("missing test mailbox")
	}
	for _, row := range world.repos.fixture.rows.Repos {
		if bytes.Equal(row.GetRepoId(), repoId.Bytes()) {
			row.ConsentedSidecarIds = nil
		}
	}
	testMailRecordRole(t, world, role)
	result, err := world.client.GuidedMailPolicy(t.Context(), request)
	if err != nil || result == nil || result.Review != "" || result.Record != "" || api.sent != 0 {
		t.Fatal("unreadable inbox allowed review")
	}
}

// The device accepts a bounded compressed aggregate and refuses a
// second candidate, an unreadable body or a different reporter.
func TestMailGuidedAggregateMime(t *testing.T) {
	day := aclTestNow.UTC().Truncate(24 * time.Hour)
	settings := DefaultMailGuidedSettings()
	var packed bytes.Buffer
	writer := gzip.NewWriter(&packed)
	if _, err := writer.Write([]byte(guidedTestXml("snapshot", "none", day))); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	header := "DKIM-Signature: v=1; d=reporter.example; s=test\r\nContent-Type: multipart/mixed; boundary=boundary\r\n\r\n"
	part := "--boundary\r\nContent-Type: application/gzip\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(packed.Bytes()) + "\r\n"
	tail := "--boundary--\r\n"
	valid := []byte(header + part + tail)
	if got := settings.summary(valid, "shop.example", "reporter.example"); got == nil || !got.aligned || got.messages != 5 {
		t.Fatal("compressed report lost sources")
	}
	if settings.summary(valid, "shop.example", "other.example") != nil ||
		settings.summary([]byte(header+part+part+tail), "shop.example", "reporter.example") != nil {
		t.Fatal("ambiguous attachment or signer")
	}
	settings.Report.InflateBytes = packed.Len() + 1
	if settings.summary(valid, "shop.example", "reporter.example") != nil {
		t.Fatal("expansion limit ignored")
	}
}

// A legacy intake could omit the very senders whose alignment matters.
// An operator can attest only completed days, and that basis must still
// stand through the last page and the decision to copy.
func TestMailGuidedCoverage(t *testing.T) {
	world, api, _, request := newGuidedTest(t, "none")
	client := world.client
	settings := client.settings.Guided
	start := settings.CoverageSince
	if !DefaultMailGuidedSettings().CoverageSince.IsZero() {
		t.Fatal("unconfigured device activated")
	}
	withhold := func(name string) {
		t.Helper()
		result, err := client.GuidedMailPolicy(t.Context(), request)
		if err != nil || result == nil || *result != (GuidedMailPolicy{}) {
			t.Fatalf("offered on %s", name)
		}
	}
	settings.CoverageSince = time.Time{}
	withhold("unknown intake history")
	settings.CoverageSince = start.Add(time.Millisecond)
	withhold("incomplete first day")
	settings.CoverageSince = start
	settings.Days--
	withhold("shortened horizon")
	settings.Days++
	if api.sent != 0 {
		t.Fatal("read reports before coverage")
	}
	withdraw := func() {
		api.during = nil
		settings.CoverageSince = time.Time{}
	}
	api.during = withdraw
	withhold("withdrawal during preview")
	for _, revoke := range []func(){
		func() { settings.CoverageSince = time.Time{} },
		func() { settings.CoverageSince = start.AddDate(0, 0, -1) },
		func() { api.during = withdraw },
	} {
		request.Review = ""
		settings.CoverageSince = start
		preview, err := client.GuidedMailPolicy(t.Context(), request)
		if err != nil || preview == nil || preview.Review == "" {
			t.Fatal("full trusted window", err)
		}
		request.Review = preview.Review
		revoke()
		if result, err := client.GuidedMailPolicy(t.Context(), request); result != nil || !errors.Is(err, ErrMailRecordsApproval) {
			t.Fatal("copied after change to coverage")
		}
		settings.CoverageSince = start
		if _, err := client.GuidedMailPolicy(t.Context(), request); !errors.Is(err, ErrMailRecordsApproval) {
			t.Fatal("used a consumed review")
		}
	}
}

// A missing epoch leaves the normal read intact. A projected time belongs
// only to an active, verified customer domain in the admin view.
func TestMailGuidedVerificationProjection(t *testing.T) {
	const answer = "{\"domains\":[{\"domain\":\"shop.example\",\"kind\":\"custom\",\"checked\":45000,\"prompt\":\"hidden\",\"verified_since\":13000,\"records\":[]}],\"fixes\":[]}"
	read := func(value string) (*MailRecords, error) {
		return newTestSidecarApi(t, answerWith(http.StatusOK, value)).GetMailRecords(t.Context(), false)
	}
	records, err := read(answer)
	if err != nil || len(records.Domains) != 1 || records.Domains[0].VerifiedSince != 13000 {
		t.Fatal("verification epoch not preserved", err)
	}
	records, err = read(strings.Replace(answer, "\"verified_since\":13000,", "", 1))
	if err != nil || len(records.Domains) != 1 || records.Domains[0].VerifiedSince != 0 {
		t.Fatal("old server acquired evidence", err)
	}
	for _, test := range []struct{ old, changed string }{
		{old: "13000", changed: "-1"},
		{old: "13000", changed: "45001"},
		{old: "13000", changed: "13000,\"departed\":40000"},
		{old: "13000", changed: "13000,\"management\":\"managed\""},
		{old: "hidden", changed: "ask_admin"},
		{old: "custom", changed: "label"},
	} {
		if _, err := read(strings.Replace(answer, test.old, test.changed, 1)); !errors.Is(err, ErrSidecarApiReply) {
			t.Fatal("unexpected verification evidence", test.changed)
		}
	}
}

// Platform counters omit other senders. They cannot prove alignment,
// but they also cannot claim more aligned messages than an opened report.
func TestMailGuidedAggregateAgreement(t *testing.T) {
	settings := DefaultMailGuidedSettings()
	day := aclTestNow.UTC().Truncate(24 * time.Hour)
	data := guidedTestXml("overlap", "none", day)
	data = strings.Replace(data, "<dkim>fail</dkim>", "<dkim>pass</dkim>", 1)
	summary := settings.readDmarcXml([]byte(data), "shop.example")
	if summary == nil || !summary.aligned || summary.dkimOnly != 4 || summary.both != 1 {
		t.Fatal("wrong source totals")
	}
	for _, sample := range []struct {
		platform mailGuidedCount
		valid    bool
	}{
		{platform: mailGuidedCount{}, valid: true},
		{platform: mailGuidedCount{Messages: 1, Dkim: 1, Spf: 1}, valid: true},
		{platform: mailGuidedCount{Messages: 5, Dkim: 5, Spf: 1}, valid: true},
		{platform: mailGuidedCount{Spf: 1}},
		{platform: mailGuidedCount{Messages: 1}},
		{platform: mailGuidedCount{Messages: 1, Spf: 1}},
		{platform: mailGuidedCount{Messages: 2, Dkim: 2, Spf: 2}},
		{platform: mailGuidedCount{Messages: 5, Dkim: 5}},
		{platform: mailGuidedCount{Messages: 6, Dkim: 6, Spf: 1}},
	} {
		if summary.includes(&sample.platform) != sample.valid {
			t.Fatalf("unexpected platform agreement %+v", sample.platform)
		}
	}
	const maxCount = ^uint64(0)
	large := &mailGuidedSummary{aligned: true, messages: maxCount, both: maxCount}
	row := &mailGuidedCount{Messages: maxCount, Dkim: maxCount, Spf: maxCount}
	if !large.includes(row) {
		t.Fatal("overlapping totals wrapped")
	}
	large.aligned = false
	if large.includes(&mailGuidedCount{}) {
		t.Fatal("external-only failure authorized by zero platform counts")
	}
}
