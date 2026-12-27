// §22.7's schema guard on Community (owner decision 816): what api and every URnetwork-run store may no longer hold for
// a Community network. Check (schema_guard.go) runs the first rule over the tree; the rest check what a test gathered.
//
//   - api has no network_store table, no mail_network.receiver_sidecar_id column and no /network/store or
//     /mail/receiver route (FS-149's clause; owner decision 816's answer 23): devices find a Community store's holder
//     and its mail receiver through sockets' listeners list, from live registrations alone. Check refuses a live row
//     of metadata_list.yml whose store names the table or the column, and a path of connect's api/bringyour.yml or of api/sidecar.yml, which
//     server's spec conformance holds api's route table to, at or under either route. CheckCommunityApiNames refuses
//     them in what a caller read of api's own schema and route table, server's half at T3, and
//     CheckCommunityApiHandler in what an api handler answers, T2's FakeApi or server's router. mail_host_key's
//     receiver_sidecar_id and {mxr_} stay: they are the edges' routing state, refreshed from live registrations
//     (QD-1565).
//   - CC3 holds no object, row or Redis key of a Community network's authorization log and projection, its repos or
//     its keys outside a downgrade's or a lapse's grace (§22.7's assert; FI-31): CheckCommunityStores reads every key
//     of every cluster, and the Redis keys and rows its caller gathered, and refuses each key of those families that
//     carries one of the network's ids. The network's repos are found from their repo/ objects, which name their
//     network, and their groups from their GroupForms; its sidecars and members are the caller's to name. A pb/ batch,
//     named by its minute and writer, is read for its records' repos. A shredded or moved repo/ tombstone, which holds
//     no content, passes, and so does the place/ that finds it (QD-1559).
//
// The names and families refused are the design's identifiers, so they are written here once, and
// TestSchemaGuardCommunityFamiliesCoverTheRows holds the families to §2.8's rows.
//
// Safe for concurrent use.

package sidecartest

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"
	"gopkg.in/yaml.v3"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Names in api's schema and route table, as a caller read them, which CheckCommunityApiNames holds to owner decision
// 816's answer 23.
type SchemaGuardApiNames struct {
	// Tables, a schema's prefix allowed: network_store, or public.network_store.
	Tables []string
	// Columns as table.column, a schema's prefix allowed.
	Columns []string
	// Routes as paths, a method before one and a query after it allowed: "POST /network/store/" is /network/store.
	Routes []string
}

// What a refused name is.
const (
	schemaGuardApiTable  = "table"
	schemaGuardApiColumn = "column"
	schemaGuardApiRoute  = "route"
)

// One name owner decision 816's answer 23 took out of api.
type schemaGuardApiRefusal struct {
	kind string
	name string
	why  string
}

// The store row's table, the receiver row's column, and their routes, as v78 of §2.8's list dropped them.
func schemaGuardCommunityApiRefusals() []*schemaGuardApiRefusal {
	return []*schemaGuardApiRefusal{
		{kind: schemaGuardApiTable, name: "network_store", why: "a Community store's holder shows only as its evs/store listener"},
		{kind: schemaGuardApiColumn, name: "mail_network.receiver_sidecar_id", why: "a Community network's mail receiver shows only as its smtp/25/mx listener"},
		{kind: schemaGuardApiRoute, name: "/network/store", why: "devices find a store's holder through sockets' listeners list"},
		{kind: schemaGuardApiRoute, name: "/mail/receiver", why: "devices find the mail receiver through sockets' listeners list"},
	}
}

// A path no api serves, which a handler must answer 404 for its other answers to say anything.
const schemaGuardControlRoute = "/schema-guard/no-such-route"

// A table as the refusals read it: lower case, its quotes and a schema's prefix dropped.
func schemaGuardTableName(table string) string {
	table = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(table), `"`, ""))
	if index := strings.LastIndexByte(table, '.'); 0 <= index {
		return table[index+1:]
	}
	return table
}

// A column as table.column, lower case, its quotes and a schema's prefix dropped.
func schemaGuardColumnName(column string) string {
	parts := strings.Split(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(column), `"`, "")), ".")
	if 2 < len(parts) {
		parts = parts[len(parts)-2:]
	}
	return strings.Join(parts, ".")
}

// A route as its path, lower case: a method before it, a query after it and a trailing slash dropped.
func schemaGuardRoutePath(route string) string {
	route = strings.TrimSpace(route)
	if _, path, found := strings.Cut(route, " "); found {
		route = strings.TrimSpace(path)
	}
	route, _, _ = strings.Cut(route, "?")
	if 1 < len(route) {
		route = strings.TrimRight(route, "/")
	}
	return strings.ToLower(route)
}

// Each name in names that owner decision 816's answer 23 took out of api, sorted: the store row's table, the receiver
// row's column, and their routes, a path under either route included. Empty is the pass, and names that hold no name
// at all are an error, since they show that nothing was read.
func CheckCommunityApiNames(names *SchemaGuardApiNames) ([]string, error) {
	if names == nil || len(names.Tables)+len(names.Columns)+len(names.Routes) == 0 {
		return nil, errors.New("no table, column or route to read")
	}
	return checkCommunityApiNames(names), nil
}

func checkCommunityApiNames(names *SchemaGuardApiNames) []string {
	findings := []string{}
	refuse := func(refusal *schemaGuardApiRefusal, shown string) {
		findings = append(findings, fmt.Sprintf("api %s %s, which owner decision 816's answer 23 took out of api (FS-149): %s", refusal.kind, shown, refusal.why))
	}
	for _, refusal := range schemaGuardCommunityApiRefusals() {
		switch refusal.kind {
		case schemaGuardApiTable:
			for _, table := range names.Tables {
				if schemaGuardTableName(table) == refusal.name {
					refuse(refusal, table)
				}
			}
		case schemaGuardApiColumn:
			for _, column := range names.Columns {
				if schemaGuardColumnName(column) == refusal.name {
					refuse(refusal, column)
				}
			}
		case schemaGuardApiRoute:
			for _, route := range names.Routes {
				if path := schemaGuardRoutePath(route); path == refusal.name || strings.HasPrefix(path, refusal.name+"/") {
					refuse(refusal, route)
				}
			}
		}
	}
	slices.Sort(findings)
	return slices.Compact(findings)
}

// Serves each route owner decision 816's answer 23 took out of api, and a path under it, to handler with each method,
// as api's router takes a request from any caller, and answers a finding for each it answers with anything but 404,
// 405 included, which says the path is served under another method. A handler that answers a path no api has with
// anything but 404 cannot be read this way, so that is an error rather than a pass.
func CheckCommunityApiHandler(ctx context.Context, handler http.Handler) ([]string, error) {
	methods := []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
	serve := func(method string, path string) int {
		request := httptest.NewRequestWithContext(ctx, method, "http://api.invalid"+path, nil)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder.Code
	}
	for _, method := range methods {
		if status := serve(method, schemaGuardControlRoute); status != http.StatusNotFound {
			return nil, fmt.Errorf("the handler answers %s %s, a path no api has, with %d, so its answers say nothing of the routes it serves", method, schemaGuardControlRoute, status)
		}
	}
	findings := []string{}
	for _, refusal := range schemaGuardCommunityApiRefusals() {
		if refusal.kind != schemaGuardApiRoute {
			continue
		}
		for _, path := range []string{refusal.name, refusal.name + "/0"} {
			for _, method := range methods {
				if status := serve(method, path); status != http.StatusNotFound {
					findings = append(findings, fmt.Sprintf("api answers %s %s with %d, a route owner decision 816's answer 23 took out of api (FS-149): %s", method, path, status, refusal.why))
				}
			}
		}
	}
	return findings, nil
}

// The paths each spec serves, by the spec's file: connect's api/bringyour.yml and this repository's api/sidecar.yml, whose
// paths together server's spec conformance holds api's route table to. A spec that cannot be read, or names no path, is an
// error, since then no route of it was held to anything.
func (self *SchemaGuard) apiRoutes() (map[string][]string, error) {
	if len(self.sources.OpenApiPaths) == 0 {
		return nil, errors.New("no OpenAPI spec is named, so api's routes were not read")
	}
	routes := map[string][]string{}
	for _, path := range self.sources.OpenApiPaths {
		if path == "" {
			return nil, errors.New("an OpenAPI spec has no name, so api's routes were not read")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("api's routes: %w", err)
		}
		spec := struct {
			Paths map[string]yaml.Node `yaml:"paths"`
		}{}
		if err := yaml.Unmarshal(data, &spec); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if len(spec.Paths) == 0 {
			return nil, fmt.Errorf("%s names no path, so api's routes were not read", path)
		}
		routes[path] = slices.Sorted(maps.Keys(spec.Paths))
	}
	return routes, nil
}

// Owner decision 816's answer 23 over the tree: a live row of the list whose store names the store row's table or the
// receiver row's column, and a path of the spec at or under either route.
func (self *SchemaGuard) communityFindings() ([]string, error) {
	findings := []string{}
	for _, row := range self.list.LiveRows() {
		body, _ := metadataSplitStore(row.Store)
		words := metadataKeyTokenPattern.ReplaceAllString(body, " ")
		names := &SchemaGuardApiNames{}
		for _, match := range metadataQualifiedColumnPattern.FindAllStringSubmatch(words, -1) {
			names.Columns = append(names.Columns, match[1]+"."+match[2])
		}
		names.Tables = metadataSnakePattern.FindAllString(metadataQualifiedColumnPattern.ReplaceAllString(words, " "), -1)
		for _, finding := range checkCommunityApiNames(names) {
			findings = append(findings, fmt.Sprintf("row %s's store names %s", row.Id, finding))
		}
	}
	routes, err := self.apiRoutes()
	if err != nil {
		return nil, err
	}
	for _, path := range slices.Sorted(maps.Keys(routes)) {
		for _, finding := range checkCommunityApiNames(&SchemaGuardApiNames{Routes: routes[path]}) {
			findings = append(findings, fmt.Sprintf("%s serves %s", path, finding))
		}
	}
	return findings, nil
}

// A Community network CheckCommunityStores holds CC3 to.
type SchemaGuardCommunityNetwork struct {
	NetworkId sidecar.Id
	// A downgrade's or a lapse's grace runs, so api and the hosted store keep the network's hosted copies until it ends
	// (§20.7), and nothing of the network is refused.
	InGrace bool
	// The network's ids that the stores do not tie to it: its sidecars' (gkm/kp/, gkm/rk/, gkm/welcome/) and members'
	// (gkm/recovery/), and any repo or group the test made. Each repo whose repo/ object names the network, and each
	// group a GroupForm of such a repo names, is found from the stores and added.
	RepoIds    []sidecar.Id
	GroupIds   []sidecar.Id
	SidecarIds []sidecar.Id
	MemberIds  []sidecar.Id
}

// A sidecar Postgres row as T3 gathers one for CheckCommunityStores: its table, and the network it is of.
type SchemaGuardStoredRow struct {
	Table     string
	NetworkId sidecar.Id
}

// What a Community network's data is, by family, for a finding.
const (
	schemaGuardCommunityLog   = "authorization log and projection"
	schemaGuardCommunityRepos = "repos"
	schemaGuardCommunityKeys  = "keys"
)

// One family of a Community network's data: object keys, Redis hash tags or table names that start with prefix.
type schemaGuardCommunityFamily struct {
	prefix string
	what   string
}

// The object families of a network's authorization log and projection (api-7), its repos (evs's) and its keys
// (gkm's). Not here, since Community keeps them or no network owns them: rev/'s token revocations and hold/'s
// preservation holds, which api writes for any network's clients, and a cluster's sentinel/.
func schemaGuardCommunityObjectFamilies() []*schemaGuardCommunityFamily {
	families := []*schemaGuardCommunityFamily{
		{prefix: "proj/", what: schemaGuardCommunityLog},
		{prefix: "projrows/", what: schemaGuardCommunityLog},
		{prefix: "gkm/", what: schemaGuardCommunityKeys},
	}
	for _, prefix := range []string{"repo/", "place/", "head/", "log/", "slot/", "seg/", "idx/", "pmap/", "pack/", "pidx/", "spidx/", "hp/", "pb/", "drops/", "dropscan/", "reseed/", "reseed-update/", "reseed-import/", "migrate-pmap/", "held/"} {
		families = append(families, &schemaGuardCommunityFamily{prefix: prefix, what: schemaGuardCommunityRepos})
	}
	return families
}

// The Redis families, by the first word of their hash tag: api-7's {acl_} and {scf_}; evs's verified heads, leases,
// push sequences and drop hints; gkm's {gka_}. Not here: {evsc_}, keyed by client, {evsn_} and {nvb_}, a night's and a
// cluster's, and {scp_} and {wakeq_}, the push sender's, which Community keeps.
func schemaGuardCommunityRedisFamilies() []*schemaGuardCommunityFamily {
	return []*schemaGuardCommunityFamily{
		{prefix: "acl_", what: schemaGuardCommunityLog},
		{prefix: "scf_", what: schemaGuardCommunityLog},
		{prefix: "evsh_", what: schemaGuardCommunityRepos},
		{prefix: "evsl_", what: schemaGuardCommunityRepos},
		{prefix: "evsq_", what: schemaGuardCommunityRepos},
		{prefix: "evsd_", what: schemaGuardCommunityRepos},
		{prefix: "gka_", what: schemaGuardCommunityKeys},
	}
}

// The tables: api-7's network_acl_head, the log's head.
func schemaGuardCommunityTables() []*schemaGuardCommunityFamily {
	return []*schemaGuardCommunityFamily{
		{prefix: "network_acl_head", what: schemaGuardCommunityLog},
	}
}

// The family name starts, or nil.
func schemaGuardCommunityFamilyOf(families []*schemaGuardCommunityFamily, name string) *schemaGuardCommunityFamily {
	for _, family := range families {
		if strings.HasPrefix(name, family.prefix) {
			return family
		}
	}
	return nil
}

// The repo states whose repo/ object is a tombstone holding no content: shredded, and moved once the wire declares it
// (storage-wire; D-EVS-77), read by its name so the exemption follows that declaration (QD-1559).
func schemaGuardTombstoneStates() []protocol.EvsRepoState {
	states := []protocol.EvsRepoState{protocol.EvsRepoState_EVS_REPO_SHREDDED}
	if moved := protocol.EvsRepoState(0).Descriptor().Values().ByName("EVS_REPO_MOVED"); moved != nil {
		states = append(states, protocol.EvsRepoState(moved.Number()))
	}
	return states
}

// The network each held id form names, as a store's keys carry them: lower-case hex for an object key's id and the
// 8-4-4-4-12 form for a Redis tag's.
type schemaGuardCommunityIds struct {
	formNetworks map[string]*SchemaGuardCommunityNetwork
}

func (self *schemaGuardCommunityIds) add(network *SchemaGuardCommunityNetwork, id sidecar.Id) {
	self.formNetworks[sidecar.EvsKeyId(id)] = network
	self.formNetworks[id.String()] = network
}

// The network one of key's segments names, or nil.
func (self *schemaGuardCommunityIds) objectNetwork(key string) *SchemaGuardCommunityNetwork {
	for _, segment := range strings.Split(key, "/") {
		if network := self.formNetworks[segment]; network != nil {
			return network
		}
	}
	return nil
}

// Each object, Redis key and row of a held Community network's authorization log and projection, repos or keys in the
// stores, a network in a grace held to nothing, sorted, each naming the key and the network. Empty is the pass. An
// error means a store could not be read, or there was none to read, which is no pass. An object the check must decode
// and cannot, a repo/ object, a GroupForm or a pb/ batch, is a finding, since the guard cannot tell whose it is.
func (self *SchemaGuard) CheckCommunityStores(ctx context.Context, stores *SchemaGuardStores, networks []*SchemaGuardCommunityNetwork) ([]string, error) {
	if stores == nil || (stores.Blobs == nil && len(stores.RedisKeys) == 0 && len(stores.Rows) == 0) {
		return nil, errors.New("no store to read")
	}
	ids := &schemaGuardCommunityIds{formNetworks: map[string]*SchemaGuardCommunityNetwork{}}
	networkIdNetworks := map[sidecar.Id]*SchemaGuardCommunityNetwork{}
	for _, network := range networks {
		if network == nil || network.NetworkId == (sidecar.Id{}) {
			return nil, errors.New("a Community network with no id")
		}
		if network.InGrace {
			continue
		}
		networkIdNetworks[network.NetworkId] = network
		ids.add(network, network.NetworkId)
		for _, idList := range [][]sidecar.Id{network.RepoIds, network.GroupIds, network.SidecarIds, network.MemberIds} {
			for _, id := range idList {
				ids.add(network, id)
			}
		}
	}
	findings := map[string]string{}
	find := func(key string, finding string) {
		if _, found := findings[key]; !found {
			findings[key] = finding
		}
	}
	held := func(network *SchemaGuardCommunityNetwork, what string) string {
		return fmt.Sprintf("of Community network %s's %s, outside a grace (§22.7; owner decision 816)", network.NetworkId, what)
	}

	clusters := []sidecar.BlobCluster{}
	if stores.Blobs != nil {
		var err error
		clusters, err = schemaGuardClusters(stores.Blobs)
		if err != nil {
			return nil, err
		}
	}
	listKeys := func(prefix string) (map[sidecar.BlobCluster][]string, error) {
		clusterKeys := map[sidecar.BlobCluster][]string{}
		for _, cluster := range clusters {
			err := schemaGuardListKeys(ctx, cluster, prefix, self.settings.ListPageCount, func(key string) {
				clusterKeys[cluster] = append(clusterKeys[cluster], key)
			})
			if err != nil {
				return nil, err
			}
		}
		return clusterKeys, nil
	}

	// the held networks' repos, by their repo/ objects, and which of them are tombstones
	tombstoneStates := schemaGuardTombstoneStates()
	tombstoneRepoKeyIds := map[string]bool{}
	repoKeys, err := listKeys(sidecar.EvsRepoObjectKeyPrefix)
	if err != nil {
		return nil, err
	}
	for cluster, keys := range repoKeys {
		for _, key := range keys {
			repoKeyId := strings.TrimPrefix(key, sidecar.EvsRepoObjectKeyPrefix)
			repoIdBytes, err := hex.DecodeString(repoKeyId)
			repoId, idErr := sidecar.IdFromBytes(repoIdBytes)
			if err != nil || idErr != nil {
				find(cluster.ClusterId()+" "+key, fmt.Sprintf("cluster %s holds %s, which names no repo id, so the guard cannot tell whose repo it is", cluster.ClusterId(), key))
				continue
			}
			object, _, err := sidecar.ReadEvsRepoObject(ctx, cluster, repoId)
			if errors.Is(err, sidecar.ErrEvsRepoInvalid) {
				find(cluster.ClusterId()+" "+key, fmt.Sprintf("cluster %s holds %s, which does not parse (%v), so the guard cannot tell whose repo it is", cluster.ClusterId(), key, err))
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("reading %s on cluster %s: %w", key, cluster.ClusterId(), err)
			}
			networkId, err := sidecar.IdFromBytes(object.GetNetworkId())
			if err != nil {
				// a repo/ without a network reads as held (evs.proto), and so as no Community network's
				continue
			}
			network := networkIdNetworks[networkId]
			if network == nil {
				continue
			}
			ids.add(network, repoId)
			if slices.Contains(tombstoneStates, object.GetState()) {
				tombstoneRepoKeyIds[repoKeyId] = true
			}
		}
	}

	// the held repos' groups, by their GroupForms
	formKeys, err := listKeys("gkm/repo/")
	if err != nil {
		return nil, err
	}
	for cluster, keys := range formKeys {
		for _, key := range keys {
			network := ids.objectNetwork(strings.TrimPrefix(key, "gkm/"))
			if network == nil {
				continue
			}
			body, err := schemaGuardReadObject(ctx, cluster, key, self.settings.MaxDecodedObjectByteCount)
			if errors.Is(err, errSchemaGuardObjectTooLarge) {
				find(cluster.ClusterId()+" "+key, fmt.Sprintf("cluster %s holds %s, a GroupForm past the guard's bound, so the guard cannot tell which group's objects are %s's", cluster.ClusterId(), key, network.NetworkId))
				continue
			}
			if err != nil {
				return nil, err
			}
			signed := &bridge.Signed{}
			form := &protocol.GroupForm{}
			groupId, groupErr := sidecar.Id{}, error(nil)
			if err := proto.Unmarshal(body, signed); err != nil {
				groupErr = err
			} else if err := proto.Unmarshal(signed.GetBody(), form); err != nil {
				groupErr = err
			} else {
				groupId, groupErr = sidecar.IdFromBytes(form.GetGroupId())
			}
			if groupErr != nil {
				find(cluster.ClusterId()+" "+key, fmt.Sprintf("cluster %s holds %s, a GroupForm naming no group (%v), so the guard cannot tell which group's objects are %s's", cluster.ClusterId(), key, groupErr, network.NetworkId))
				continue
			}
			ids.add(network, groupId)
			if previousGroupId, err := sidecar.IdFromBytes(form.GetPreviousGroupId()); err == nil {
				ids.add(network, previousGroupId)
			}
		}
	}

	// every object of a family, by the ids its key carries, or for a pb/ batch by its records' repos
	objectFamilies := schemaGuardCommunityObjectFamilies()
	allKeys, err := listKeys("")
	if err != nil {
		return nil, err
	}
	for cluster, keys := range allKeys {
		for _, key := range keys {
			family := schemaGuardCommunityFamilyOf(objectFamilies, key)
			if family == nil {
				continue
			}
			if repoKeyId, tombstone := strings.CutPrefix(key, sidecar.EvsRepoObjectKeyPrefix); tombstone && tombstoneRepoKeyIds[repoKeyId] {
				continue
			}
			if repoKeyId, placement := strings.CutPrefix(key, sidecar.EvsPlaceKeyPrefix); placement && tombstoneRepoKeyIds[repoKeyId] {
				continue
			}
			if family.prefix == "pb/" {
				body, err := schemaGuardReadObject(ctx, cluster, key, self.settings.MaxDecodedObjectByteCount)
				if errors.Is(err, errSchemaGuardObjectTooLarge) {
					find(cluster.ClusterId()+" "+key, fmt.Sprintf("cluster %s holds %s, a batch past the guard's bound, so the guard cannot tell whose records it holds", cluster.ClusterId(), key))
					continue
				}
				if err != nil {
					return nil, err
				}
				batch, err := sidecar.ParseEvsBatchFormat2(body)
				if err != nil {
					find(cluster.ClusterId()+" "+key, fmt.Sprintf("cluster %s holds %s, a batch that does not parse (%v), so the guard cannot tell whose records it holds", cluster.ClusterId(), key, err))
					continue
				}
				for _, record := range batch.Records {
					if network := ids.formNetworks[sidecar.EvsKeyId(record.RepoId)]; network != nil {
						find(cluster.ClusterId()+" "+key, fmt.Sprintf("cluster %s holds %s, a batch holding a record of repo %s, %s", cluster.ClusterId(), key, record.RepoId, held(network, family.what)))
						break
					}
				}
				continue
			}
			if network := ids.objectNetwork(key); network != nil {
				find(cluster.ClusterId()+" "+key, fmt.Sprintf("cluster %s holds %s, %s", cluster.ClusterId(), key, held(network, family.what)))
			}
		}
	}

	redisFamilies := schemaGuardCommunityRedisFamilies()
	for _, key := range stores.RedisKeys {
		tag, _, ok := storedRedisTag(key)
		if !ok {
			continue
		}
		family := schemaGuardCommunityFamilyOf(redisFamilies, tag)
		if family == nil {
			continue
		}
		if network := ids.formNetworks[strings.TrimPrefix(tag, family.prefix)]; network != nil {
			find("redis "+key, fmt.Sprintf("Redis holds %s, %s", key, held(network, family.what)))
		}
	}

	tables := schemaGuardCommunityTables()
	for _, row := range stores.Rows {
		family := schemaGuardCommunityFamilyOf(tables, schemaGuardTableName(row.Table))
		if family == nil {
			continue
		}
		if network := networkIdNetworks[row.NetworkId]; network != nil {
			find("table "+row.Table+" "+row.NetworkId.String(), fmt.Sprintf("table %s holds a row %s", row.Table, held(network, family.what)))
		}
	}
	return slices.Sorted(maps.Values(findings)), nil
}

// An object past the guard's bound for one it decodes.
var errSchemaGuardObjectTooLarge = errors.New("past the guard's bound")

// An object's whole body, errSchemaGuardObjectTooLarge past maxByteCount.
func schemaGuardReadObject(ctx context.Context, cluster sidecar.BlobCluster, key string, maxByteCount int64) ([]byte, error) {
	object, err := cluster.Get(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("reading %s on cluster %s: %w", key, cluster.ClusterId(), err)
	}
	defer object.Body.Close()
	body, err := io.ReadAll(io.LimitReader(object.Body, maxByteCount+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s on cluster %s: %w", key, cluster.ClusterId(), err)
	}
	if maxByteCount < int64(len(body)) {
		return nil, fmt.Errorf("%s on cluster %s is over %d bytes: %w", key, cluster.ClusterId(), maxByteCount, errSchemaGuardObjectTooLarge)
	}
	return body, nil
}
