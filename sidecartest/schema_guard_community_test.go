// §22.7's schema guard on Community (owner decision 816): the tree names no network_store table,
// mail_network.receiver_sidecar_id column or /network/store or /mail/receiver route, and a planted one of each fails
// (FS-149's clause, answer 23); and CC3 holding a Community network's authorization log and projection, repos or keys
// outside a grace fails, family by family, while another network's, a grace's and a tombstone's pass.

package sidecartest

import (
	"bytes"
	"context"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/gkmservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The tree as it stands: no live row names the refused table or column, and api's spec serves neither refused route.
func TestSchemaGuardCommunityPassesTheTree(t *testing.T) {
	guard, err := LoadSchemaGuard()
	if err != nil {
		t.Fatal(err)
	}
	findings, err := guard.communityFindings()
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range findings {
		t.Error(finding)
	}
	routes, err := guard.apiRoutes()
	if err != nil {
		t.Fatal(err)
	}
	// the spec read is api's: it serves the client removal a Community revocation calls (owner decision 816's answer 15)
	// and it is both specs, Sidecar's own beside connect's
	for path, want := range map[string]string{guard.sources.OpenApiPaths[0]: "/network/remove-client", guard.sources.OpenApiPaths[1]: "/sidecar/bind"} {
		if !slices.Contains(routes[path], want) {
			t.Errorf("%s holds %d paths and no %s", path, len(routes[path]), want)
		}
	}
}

// Rows the test tree's list gains: the store row and the receiver row as v76 had them, and rows whose words come near
// them and pass: a column of mail_host_key's (QD-1565), and the refused table named in a row's commentary alone.
const testGuardCommunityRows = `api-2:
  service: api
  store: network_store (the holder's sidecar_id and the store Genesis's SHA-256)
  sees: a store's holder
  why: finding the holder
  ttl: while it holds
  owner: §7.9
mx-1:
  service: mxedge
  store: mail_network.receiver_sidecar_id and mail_host_key.receiver_sidecar_id
  sees: the receiver
  why: routing mail
  ttl: while it receives
  owner: §15.4
mx-2:
  service: mxedge
  store: mail_host_key.receiver_sidecar_id (no network_store row, owner decision 816's answer 23)
  sees: a host key's receiver
  why: routing mail
  ttl: 30 d after retirement
  owner: §15.4
`

// A live row whose store names the store row's table or the receiver row's column fails; words near them do not.
func TestSchemaGuardCommunityRefusesTheStoreRowsInTheList(t *testing.T) {
	tree := newTestGuardTree(t)
	tree.list += testGuardCommunityRows
	guard, err := tree.open()
	if err != nil {
		t.Fatal(err)
	}
	findings, err := guard.communityFindings()
	if err != nil {
		t.Fatal(err)
	}
	wantGuardFindings(t, findings,
		"row api-2's store names api table network_store",
		"row mx-1's store names api column mail_network.receiver_sidecar_id")
}

// A path of api's spec at or under either refused route fails; one that only begins alike does not.
func TestSchemaGuardCommunityRefusesARouteInTheSpec(t *testing.T) {
	tree := newTestGuardTree(t)
	tree.spec += "  /network/store:\n    get: {}\n  /network/storefront:\n    get: {}\n"
	tree.sidecarSpec += "  /mail/receiver/{sidecar_id}:\n    put: {}\n"
	guard, err := tree.open()
	if err != nil {
		t.Fatal(err)
	}
	findings, err := guard.communityFindings()
	if err != nil {
		t.Fatal(err)
	}
	wantGuardFindings(t, findings,
		"serves api route /mail/receiver/{sidecar_id}",
		"serves api route /network/store, which owner decision 816's answer 23 took out of api")
	if findings, err = guard.Check(); err != nil || len(findings) != 2 {
		t.Errorf("Check does not run the Community rules: %v\n%s", err, strings.Join(findings, "\n"))
	}
}

// With no spec to read, api's routes are held to nothing, so the check fails rather than pass.
func TestSchemaGuardCommunityNeedsTheSpec(t *testing.T) {
	for _, planted := range []struct {
		name string
		edit func(tree *testGuardTree, sources *SchemaGuardSources)
	}{
		{name: "none named", edit: func(tree *testGuardTree, sources *SchemaGuardSources) { sources.OpenApiPaths = nil }},
		{name: "one with no name", edit: func(tree *testGuardTree, sources *SchemaGuardSources) { sources.OpenApiPaths[1] = "" }},
		{name: "a missing file", edit: func(tree *testGuardTree, sources *SchemaGuardSources) { sources.OpenApiPaths[0] += ".missing" }},
		{name: "a missing second file", edit: func(tree *testGuardTree, sources *SchemaGuardSources) { sources.OpenApiPaths[1] += ".missing" }},
		{name: "no paths", edit: func(tree *testGuardTree, sources *SchemaGuardSources) {
			tree.write(testGuardSpecPath, "openapi: 3.0.0\n")
		}},
		{name: "no paths in the second", edit: func(tree *testGuardTree, sources *SchemaGuardSources) {
			tree.write(testGuardSidecarSpecPath, "openapi: 3.0.0\n")
		}},
	} {
		tree := newTestGuardTree(t)
		guard, err := tree.openSources(func(sources *SchemaGuardSources) { planted.edit(tree, sources) })
		if err != nil {
			t.Fatal(err)
		}
		if _, err := guard.Check(); err == nil {
			t.Errorf("%s: Check passed", planted.name)
		}
	}
}

// Each refused name in each form a schema or a route table writes it fails, and its neighbors pass.
func TestSchemaGuardCommunityApiNamesRefuseEachName(t *testing.T) {
	findings, err := CheckCommunityApiNames(&SchemaGuardApiNames{
		Tables:  []string{"network_store", "public.network_store", `"NETWORK_STORE"`, "network_stores", "mail_network", "network_store_holder"},
		Columns: []string{"mail_network.receiver_sidecar_id", "public.mail_network.receiver_sidecar_id", "mail_host_key.receiver_sidecar_id", "mail_network.receiver", "network_store.holder"},
		Routes: []string{"/network/store", "POST /network/store/", "/mail/receiver/{sidecar_id}?cursor=1", "GET /Mail/Receiver",
			"/network/storefront", "/evs/v1/repos/{repo_id}/restore", "/mail/receivers", "/socket/listeners"},
	})
	if err != nil {
		t.Fatal(err)
	}
	wantGuardFindings(t, findings,
		`api column mail_network.receiver_sidecar_id`,
		`api column public.mail_network.receiver_sidecar_id`,
		`api route /mail/receiver/{sidecar_id}?cursor=1`,
		`api route /network/store,`,
		`api route GET /Mail/Receiver`,
		`api route POST /network/store/`,
		`api table "NETWORK_STORE"`,
		`api table network_store,`,
		`api table public.network_store`)
	if _, err := CheckCommunityApiNames(&SchemaGuardApiNames{}); err == nil {
		t.Errorf("read no name and passed")
	}
	if _, err := CheckCommunityApiNames(nil); err == nil {
		t.Errorf("read nothing and passed")
	}
}

// T2's api serves neither refused route.
func TestSchemaGuardCommunityApiHandlerPassesTheFakeApi(t *testing.T) {
	clock := NewFakeClock(DefaultClockStart())
	faults := NewFaultQueue()
	cluster, err := NewFakeBlobs(clock, faults, nil, DefaultFakeBlobsSettings()).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	api := NewFakeApi(t.Context(), clock, faults, nil, cluster, nil)
	findings, err := CheckCommunityApiHandler(t.Context(), api)
	if err != nil {
		t.Fatal(err)
	}
	wantGuardFindings(t, findings)
}

// A handler serving a refused route fails for each method it answers, a 405 included.
func TestSchemaGuardCommunityApiHandlerRefusesARouteItServes(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /network/store", func(writer http.ResponseWriter, request *http.Request) {})
	mux.HandleFunc("POST /mail/receiver/{sidecar_id}", func(writer http.ResponseWriter, request *http.Request) {})
	mux.HandleFunc("POST /network/remove-client", func(writer http.ResponseWriter, request *http.Request) {})
	findings, err := CheckCommunityApiHandler(t.Context(), mux)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"api answers GET /network/store with 200", "api answers POST /network/store with 405",
		"api answers POST /mail/receiver/0 with 200", "api answers GET /mail/receiver/0 with 405"} {
		if !slices.ContainsFunc(findings, func(finding string) bool { return strings.HasPrefix(finding, want) }) {
			t.Errorf("no finding %q:\n%s", want, strings.Join(findings, "\n"))
		}
	}
	if slices.ContainsFunc(findings, func(finding string) bool { return strings.Contains(finding, "remove-client") }) {
		t.Errorf("a route api keeps was refused:\n%s", strings.Join(findings, "\n"))
	}
}

// A handler that answers every path alike says nothing of which it serves, so it cannot pass.
func TestSchemaGuardCommunityApiHandlerCannotReadAHandlerThatAnswersEverything(t *testing.T) {
	everything := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusUnauthorized)
	})
	if _, err := CheckCommunityApiHandler(t.Context(), everything); err == nil {
		t.Errorf("a handler answering 401 to every path passed")
	}
}

// CC3 as a test of a Pro network P and a Community network C would leave it: P's log, repo and keys, and nothing of
// C's until a test plants it.
type testCommunityStores struct {
	t         *testing.T
	blobs     *FakeBlobs
	redis     *FakeRedis
	rows      []*SchemaGuardStoredRow
	community *SchemaGuardCommunityNetwork
}

func newTestCommunityStores(t *testing.T) *testCommunityStores {
	t.Helper()
	blobs, redis := newTestGuardStores(t)
	stores := &testCommunityStores{
		t:     t,
		blobs: blobs,
		redis: redis,
		community: &SchemaGuardCommunityNetwork{
			NetworkId:  sidecar.NewId(),
			SidecarIds: []sidecar.Id{sidecar.NewId()},
			MemberIds:  []sidecar.Id{sidecar.NewId()},
		},
	}
	proNetworkId := sidecar.NewId()
	proRepoId := sidecar.NewId()
	stores.putRepo(proRepoId, proNetworkId, protocol.EvsRepoState_EVS_REPO_ACTIVE)
	stores.put("meta-1", "head/"+sidecar.EvsKeyId(proRepoId)+"/_", []byte{0x01})
	stores.put("seg-1", "seg/"+sidecar.EvsKeyId(proRepoId)+"/00000001", []byte{0x02})
	stores.put("meta-1", sidecar.ConfigEntryKey(proNetworkId, 0), []byte{0x03})
	stores.putForm(proRepoId, sidecar.NewId())
	stores.putBatch("pb/2026120300/00/00000001-00000001", proRepoId)
	setTestRedisKey(t, redis, sidecar.AclEntryCacheKey(proNetworkId))
	setTestRedisKey(t, redis, "{evsh_"+sidecar.EvsKeyId(proRepoId)+"}")
	stores.rows = append(stores.rows, &SchemaGuardStoredRow{Table: "network_acl_head", NetworkId: proNetworkId})
	return stores
}

func (self *testCommunityStores) put(clusterId string, key string, body []byte) {
	self.t.Helper()
	cluster, err := self.blobs.Cluster(clusterId)
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := cluster.PutIfNoneMatch(context.Background(), key, body, nil); err != nil {
		self.t.Fatal(err)
	}
}

// A repo/ object naming networkId, in state, and the place/ that finds it.
func (self *testCommunityStores) putRepo(repoId sidecar.Id, networkId sidecar.Id, state protocol.EvsRepoState) {
	self.t.Helper()
	object := &protocol.EvsRepoObject{
		RepoId:    repoId.Bytes(),
		Kind:      protocol.RepoKind_REPO_KIND_GENERAL,
		State:     state,
		Format:    sidecar.EvsRepoFormat1,
		NetworkId: networkId.Bytes(),
	}
	if state != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		object.DeletionId = sidecar.NewId().Bytes()
		object.StateSigner = sidecar.NewId().Bytes()
	}
	objectBytes, err := sidecar.MarshalEvsRepoObject(object)
	if err != nil {
		self.t.Fatal(err)
	}
	self.put("meta-1", sidecar.EvsRepoObjectKey(repoId), objectBytes)
	self.put("meta-1", sidecar.EvsPlaceKey(repoId), []byte("meta-1"))
}

// The repo's first GroupForm, Signed, naming groupId.
func (self *testCommunityStores) putForm(repoId sidecar.Id, groupId sidecar.Id) {
	self.t.Helper()
	form, err := proto.Marshal(&protocol.GroupForm{RepoId: repoId.Bytes(), GroupId: groupId.Bytes(), Generation: 1})
	if err != nil {
		self.t.Fatal(err)
	}
	signed, err := proto.Marshal(&bridge.Signed{Body: form, SignerId: sidecar.NewId().Bytes()})
	if err != nil {
		self.t.Fatal(err)
	}
	self.put("meta-1", gkmservice.GkmFormKey(repoId, 1), signed)
}

// A pb/ batch holding one push record of the repo's.
func (self *testCommunityStores) putBatch(key string, repoId sidecar.Id) {
	self.t.Helper()
	writer := sidecar.NewEvsBatchWriter(1, 1, 1, 1)
	if _, err := writer.Add(&sidecar.EvsBatchRecord{
		Type:            protocol.EvsBatchRecordType_EVS_BATCH_PUSH,
		RepoId:          repoId,
		RefId:           sidecar.NewId(),
		PushId:          sidecar.NewId(),
		SignerSidecarId: sidecar.NewId(),
		TimeMs:          1,
		Body:            []byte{0x01},
	}); err != nil {
		self.t.Fatal(err)
	}
	batch, err := writer.Bytes()
	if err != nil {
		self.t.Fatal(err)
	}
	self.put("meta-1", key, batch)
}

// What CheckCommunityStores finds of networks, C's by default.
func (self *testCommunityStores) check(networks ...*SchemaGuardCommunityNetwork) []string {
	self.t.Helper()
	if len(networks) == 0 {
		networks = []*SchemaGuardCommunityNetwork{self.community}
	}
	guard, err := newTestGuardTree(self.t).open()
	if err != nil {
		self.t.Fatal(err)
	}
	findings, err := guard.CheckCommunityStores(context.Background(), &SchemaGuardStores{
		Blobs:     self.blobs,
		RedisKeys: slices.Sorted(maps.Keys(self.redis.Dump())),
		Rows:      self.rows,
	}, networks)
	if err != nil {
		self.t.Fatal(err)
	}
	return findings
}

// Another network's log, repos and keys are no Community network's, so the stores pass.
func TestSchemaGuardCommunityStoresPassAnotherNetworks(t *testing.T) {
	wantGuardFindings(t, newTestCommunityStores(t).check())
}

// C's log and projection in any store fails: its entries and rows, its verified-read cache, version and features in
// Redis, and its head row.
func TestSchemaGuardCommunityStoresRefuseTheLog(t *testing.T) {
	stores := newTestCommunityStores(t)
	networkId := stores.community.NetworkId
	stores.put("meta-1", sidecar.ConfigEntryKey(networkId, 0), []byte{0x01})
	stores.put("meta-1", sidecar.ConfigRowsKey(networkId, bytes.Repeat([]byte{0x0f}, 32)), []byte{0x02})
	setTestRedisKey(t, stores.redis, sidecar.AclVersionKey(networkId))
	setTestRedisKey(t, stores.redis, sidecar.AclEntryCacheKey(networkId))
	setTestRedisKey(t, stores.redis, "{scf_"+networkId.String()+"}")
	stores.rows = append(stores.rows, &SchemaGuardStoredRow{Table: "network_acl_head", NetworkId: networkId})
	findings := stores.check()
	if len(findings) != 6 {
		t.Fatalf("%d findings:\n%s", len(findings), strings.Join(findings, "\n"))
	}
	for _, finding := range findings {
		if !strings.Contains(finding, networkId.String()+"'s authorization log and projection, outside a grace") {
			t.Errorf("named as %s", finding)
		}
	}
}

// C's repo fails in every family, found by its repo/ object alone: the test names no repo of C's.
func TestSchemaGuardCommunityStoresRefuseARepoFoundByItsObject(t *testing.T) {
	stores := newTestCommunityStores(t)
	repoId := sidecar.NewId()
	repoKeyId := sidecar.EvsKeyId(repoId)
	stores.putRepo(repoId, stores.community.NetworkId, protocol.EvsRepoState_EVS_REPO_ACTIVE)
	stores.put("meta-1", "head/"+repoKeyId+"/_", []byte{0x01})
	stores.put("meta-1", "slot/"+repoKeyId+"/1", []byte{0x02})
	stores.put("seg-1", "seg/"+repoKeyId+"/00000001", []byte{0x03})
	setTestRedisKey(t, stores.redis, "{evsh_"+repoKeyId+"}")
	setTestRedisKey(t, stores.redis, "{evsq_"+repoKeyId+"}")
	wantGuardFindings(t, stores.check(),
		"Redis holds {evsh_"+repoKeyId+"}",
		"Redis holds {evsq_"+repoKeyId+"}",
		"cluster meta-1 holds head/"+repoKeyId+"/_",
		"cluster meta-1 holds place/"+repoKeyId,
		"cluster meta-1 holds repo/"+repoKeyId,
		"cluster meta-1 holds slot/"+repoKeyId+"/1",
		"cluster seg-1 holds seg/"+repoKeyId+"/00000001")
}

// A pb/ batch, named by its minute and writer, fails for a record of C's repo; one that does not parse fails, since
// whose records it holds cannot be told.
func TestSchemaGuardCommunityStoresRefuseABatchRecordOfTheRepo(t *testing.T) {
	stores := newTestCommunityStores(t)
	repoId := sidecar.NewId()
	stores.community.RepoIds = []sidecar.Id{repoId}
	stores.putBatch("pb/2026120300/01/00000002-00000001", repoId)
	stores.put("meta-1", "pb/2026120300/02/00000003-00000001", []byte("no batch"))
	wantGuardFindings(t, stores.check(),
		"cluster meta-1 holds pb/2026120300/01/00000002-00000001, a batch holding a record of repo "+repoId.String(),
		"cluster meta-1 holds pb/2026120300/02/00000003-00000001, a batch that does not parse")
}

// C's keys fail: a GroupForm, its group's objects, found by that form, and the gkm objects of C's sidecars, members
// and network.
func TestSchemaGuardCommunityStoresRefuseTheKeys(t *testing.T) {
	stores := newTestCommunityStores(t)
	repoId := sidecar.NewId()
	groupId := sidecar.NewId()
	stores.community.RepoIds = []sidecar.Id{repoId}
	stores.putForm(repoId, groupId)
	keyPackageKey, err := gkmservice.GkmKeyPackageKey(stores.community.SidecarIds[0], bytes.Repeat([]byte{0x0a}, 32))
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{
		gkmservice.GkmEpochKey(groupId, 0),
		gkmservice.GkmGroupInfoKey(groupId),
		keyPackageKey,
		gkmservice.GkmReaderKeyKey(stores.community.SidecarIds[0]),
		gkmservice.GkmRecoveryWrapKey(stores.community.MemberIds[0], groupId, 1, "0123abcd0123abcd", "89ef89ef89ef89ef"),
		sidecar.GkmDelegationKeyNetworkPrefix(stores.community.NetworkId) + "00",
	}
	for _, key := range keys {
		stores.put("meta-1", key, []byte{0x01})
	}
	setTestRedisKey(t, stores.redis, gkmservice.GkmAckRedisKey(groupId))
	wants := []string{"Redis holds " + gkmservice.GkmAckRedisKey(groupId), "cluster meta-1 holds " + gkmservice.GkmFormKey(repoId, 1)}
	for _, key := range keys {
		wants = append(wants, "cluster meta-1 holds "+key+",")
	}
	slices.Sort(wants)
	findings := stores.check()
	wantGuardFindings(t, findings, wants...)
	for _, finding := range findings {
		if !strings.Contains(finding, "'s keys, outside a grace") {
			t.Errorf("named as %s", finding)
		}
	}
}

// A shredded repo's tombstone, and the place/ that finds it, hold no content and pass (QD-1559); a deleted repo's
// repo/ waits on its shred, so it fails.
func TestSchemaGuardCommunityStoresPassATombstone(t *testing.T) {
	stores := newTestCommunityStores(t)
	shreddedRepoId := sidecar.NewId()
	stores.putRepo(shreddedRepoId, stores.community.NetworkId, protocol.EvsRepoState_EVS_REPO_SHREDDED)
	deletedRepoId := sidecar.NewId()
	stores.putRepo(deletedRepoId, stores.community.NetworkId, protocol.EvsRepoState_EVS_REPO_DELETED)
	wantGuardFindings(t, stores.check(),
		"cluster meta-1 holds place/"+sidecar.EvsKeyId(deletedRepoId),
		"cluster meta-1 holds repo/"+sidecar.EvsKeyId(deletedRepoId))
}

// In a downgrade's or a lapse's grace the hosted copies stay until its end, so nothing of the network is refused.
func TestSchemaGuardCommunityStoresPassAGrace(t *testing.T) {
	stores := newTestCommunityStores(t)
	networkId := stores.community.NetworkId
	repoId := sidecar.NewId()
	stores.putRepo(repoId, networkId, protocol.EvsRepoState_EVS_REPO_ACTIVE)
	stores.put("meta-1", sidecar.ConfigEntryKey(networkId, 0), []byte{0x01})
	setTestRedisKey(t, stores.redis, sidecar.AclEntryCacheKey(networkId))
	stores.rows = append(stores.rows, &SchemaGuardStoredRow{Table: "network_acl_head", NetworkId: networkId})
	// repo/, place/, the log's entry, its Redis key and its head row
	if findings := stores.check(); len(findings) != 5 {
		t.Fatalf("outside the grace, %d findings:\n%s", len(findings), strings.Join(findings, "\n"))
	}
	stores.community.InGrace = true
	wantGuardFindings(t, stores.check())
}

// No store read, a network with no id, or a store that does not answer is no pass.
func TestSchemaGuardCommunityStoresRefuseNoStores(t *testing.T) {
	guard, err := newTestGuardTree(t).open()
	if err != nil {
		t.Fatal(err)
	}
	stores := newTestCommunityStores(t)
	networks := []*SchemaGuardCommunityNetwork{stores.community}
	for _, planted := range []struct {
		name     string
		stores   *SchemaGuardStores
		networks []*SchemaGuardCommunityNetwork
	}{
		{name: "nil stores", stores: nil, networks: networks},
		{name: "empty stores", stores: &SchemaGuardStores{}, networks: networks},
		{name: "a network with no id", stores: &SchemaGuardStores{Blobs: stores.blobs}, networks: []*SchemaGuardCommunityNetwork{{}}},
		{name: "a view with no segment cluster", stores: &SchemaGuardStores{Blobs: stores.blobs.View("meta-1")}, networks: networks},
	} {
		if _, err := guard.CheckCommunityStores(context.Background(), planted.stores, planted.networks); err == nil {
			t.Errorf("%s passed", planted.name)
		}
	}
}

// The families the check reads, against §2.8's rows: every object and Redis family of api-7's, evs's and gkm's rows is
// one of a Community network's log, repos or keys, or one the check names as kept or no network's, so a family a row
// gains is classed before the check can pass it unseen.
func TestSchemaGuardCommunityFamiliesCoverTheRows(t *testing.T) {
	list, err := LoadMetadataList()
	if err != nil {
		t.Fatal(err)
	}
	// families that are no Community network's log, repos or keys: rev/'s token revocations and hold/'s preservation
	// holds, which api writes for a Community network's clients too; a cluster's sentinel/; and Redis families keyed by
	// client, night or cluster, or the push sender's, which Community keeps
	keptObjects := []string{"rev/", "hold/", "sentinel/"}
	keptRedis := []string{"evsc_", "evsn_", "nvb_", "scp_", "wakeq_"}
	objectFamilies := schemaGuardCommunityObjectFamilies()
	redisFamilies := schemaGuardCommunityRedisFamilies()
	read := 0
	for _, row := range list.LiveRows() {
		if row.Id != "api-7" && !strings.HasPrefix(row.Id, "evs-") && !strings.HasPrefix(row.Id, "gkm-") {
			continue
		}
		for _, family := range row.Families() {
			switch family.Kind {
			case MetadataFamilyObject:
				read += 1
				if schemaGuardCommunityFamilyOf(objectFamilies, family.Name) == nil && !slices.Contains(keptObjects, family.Name) {
					t.Errorf("row %s's object family %s is neither a Community network's data nor kept", row.Id, family.Name)
				}
			case MetadataFamilyRedis:
				read += 1
				tag, _, _ := storedRedisTag(family.Name)
				if schemaGuardCommunityFamilyOf(redisFamilies, tag) == nil && !slices.Contains(keptRedis, tag) {
					t.Errorf("row %s's Redis family %s is neither a Community network's data nor kept", row.Id, family.Name)
				}
			}
		}
	}
	if read == 0 {
		t.Errorf("read no family of api-7's, evs's or gkm's rows")
	}
	for _, family := range schemaGuardCommunityTables() {
		if !slices.ContainsFunc(list.Row("api-7").Families(), func(rowFamily MetadataFamily) bool {
			return rowFamily.Kind == MetadataFamilyTable && rowFamily.Name == family.prefix
		}) {
			t.Errorf("api-7 names no table %s", family.prefix)
		}
	}
}
