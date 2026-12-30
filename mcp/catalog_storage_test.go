//go:build !js && !ios && !android && !sdk_mobile_bind

// D-MCP-37 and D-MCP-39's catalog rows (§16.5's store row; owner decision 816's answers 1, 10 and 19): MCP has no storage
// tool. A cap or a cache cap, an export, an import, a migration, an island's pairing or unpairing and a store indexer's
// designation are a person's acts in an app or at ur storage, and the cloud wizard's VM is a person's too (owner
// decision 817), so neither the design table, nor the daemon's catalog with every switch on, nor any method a tool
// reaches a network through names one: McpToolNetwork's own method set, and every interface the package declares, which
// covers the optional networks a tool asserts (McpEvsNetwork, McpStorageNetwork and the rest). A planted name of each act
// is found. evs_repos' store is a read, at R.

package mcp

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Words no tool's name holds, each a storage act's or its object's (D-MCP-37, D-MCP-39): a store and its cache, a cap,
// an island and its pairing, a migration, an export or an import, a store indexer and its designation, a holder, and
// the cloud a wizard makes a holder in.
var testStorageMcpForbiddenWords = []string{
	"storage", "store", "stores", "cache", "cap", "caps", "quota", "island", "islands", "pair", "pairs", "pairing",
	"pairings", "unpair", "migrate", "migration", "migrations", "export", "exports", "import", "imports", "indexer",
	"indexers", "designate", "holder", "cloud", "wizard", "backup",
}

// The words of a method's name that make it a storage act whatever else it says: no network method a tool reaches
// pairs, migrates, exports, imports, designates or sets a cap, nor reaches a cloud.
var testStorageMcpActWords = []string{
	"pair", "pairs", "pairing", "pairings", "unpair", "migrate", "migration", "migrations", "export", "exports", "import",
	"imports", "designate", "cap", "caps", "cloud", "wizard", "indexer", "indexers",
}

// A method's name that begins with one of these verbs acts on what follows it, so one whose words name the store, its
// cache, its holder or its backup is a storage act: StorageStatus reads, ClearCache or MoveStore acts.
var (
	testStorageMcpVerbs = []string{
		"set", "clear", "move", "retire", "join", "leave", "create", "delete", "remove", "start", "stop", "raise",
		"lower", "change", "wipe", "evict", "reset", "restore", "rotate", "switch", "make",
	}
	testStorageMcpObjects = []string{"storage", "store", "cache", "holder", "quota", "backup", "island"}
)

// A name's words: snake_case split at _, CamelCase at each upper-case letter that starts a word, all lower-cased.
func testStorageMcpWords(name string) []string {
	words := []string{}
	for _, part := range strings.Split(name, "_") {
		runes := []rune(part)
		start := 0
		for i := 1; i < len(runes); i += 1 {
			// a new word at an upper-case letter after a lower-case one, or before a lower-case one in a run of capitals
			if unicode.IsUpper(runes[i]) && (unicode.IsLower(runes[i-1]) || (i+1 < len(runes) && unicode.IsLower(runes[i+1]))) {
				words = append(words, strings.ToLower(string(runes[start:i])))
				start = i
			}
		}
		if start < len(runes) {
			words = append(words, strings.ToLower(string(runes[start:])))
		}
	}
	return words
}

// The tool names that hold a forbidden word, each with its word.
func testStorageMcpToolFindings(names []string) []string {
	findings := []string{}
	for _, name := range names {
		for _, word := range testStorageMcpWords(name) {
			if slices.Contains(testStorageMcpForbiddenWords, word) {
				findings = append(findings, name+" ("+word+")")
			}
		}
	}
	return findings
}

// The method names that are a storage act: an act word anywhere, or a verb first and a storage object after it.
func testStorageMcpMethodFindings(names []string) []string {
	findings := []string{}
	for _, name := range names {
		words := testStorageMcpWords(name)
		for _, word := range words {
			if slices.Contains(testStorageMcpActWords, word) {
				findings = append(findings, name+" ("+word+")")
			}
		}
		if 1 < len(words) && slices.Contains(testStorageMcpVerbs, words[0]) {
			for _, word := range words[1:] {
				if slices.Contains(testStorageMcpObjects, word) {
					findings = append(findings, name+" ("+words[0]+" "+word+")")
				}
			}
		}
	}
	return findings
}

// Every method of every interface the package's own files declare, whatever their build tags, by interface name.
func testStorageMcpInterfaceMethods(t *testing.T) map[string][]string {
	t.Helper()
	fileSet := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	methods := map[string][]string{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fileSet, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			spec, ok := node.(*ast.TypeSpec)
			if !ok {
				return true
			}
			declared, ok := spec.Type.(*ast.InterfaceType)
			if !ok {
				return true
			}
			for _, field := range declared.Methods.List {
				for _, name := range field.Names {
					methods[spec.Name.Name] = append(methods[spec.Name.Name], name.Name)
				}
			}
			return true
		})
	}
	if len(methods["McpToolNetwork"]) == 0 || len(methods["McpEvsNetwork"]) == 0 || len(methods["McpStorageNetwork"]) == 0 {
		t.Fatalf("the package's interfaces were not read: %v", methods)
	}
	return methods
}

// No design row, no tool the daemon registers with every switch on, and no method of McpToolNetwork or of any interface
// the package declares is a storage, pairing, migration, export, import, cap or cloud act; a planted tool and a planted
// method of each act are found, and the read evs_repos' store comes from stays a read, at R.
func TestMcpCatalogHasNoStorageOrCloudTool(t *testing.T) {
	designNames := []string{}
	for _, design := range mcpCatalogDesign {
		designNames = append(designNames, design.name)
		if design.name == "evs_repos" && (design.tier != McpTierRead || design.mayAct) {
			t.Errorf("evs_repos, whose store is read-only, is at %s, may act %t", design.tier, design.mayAct)
		}
	}
	if findings := testStorageMcpToolFindings(designNames); len(findings) != 0 {
		t.Errorf("the design table holds %v", findings)
	}
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	server := newTestMcpServer(newFakeMcpDaemon(), clock)
	server.settings.Support = sidecar.DefaultSupportSettings()
	server.settings.Support.ServiceEnabled = true
	registered := NewDaemonMcpCatalog(server, nil).Names()
	if !slices.Contains(registered, "evs_repos") {
		t.Fatalf("evs_repos is not registered: %v", registered)
	}
	if findings := testStorageMcpToolFindings(registered); len(findings) != 0 {
		t.Errorf("the daemon's catalog holds %v", findings)
	}

	networkMethods := []string{}
	networkType := reflect.TypeFor[McpToolNetwork]()
	for i := 0; i < networkType.NumMethod(); i += 1 {
		networkMethods = append(networkMethods, networkType.Method(i).Name)
	}
	if findings := testStorageMcpMethodFindings(networkMethods); len(findings) != 0 {
		t.Errorf("McpToolNetwork holds %v", findings)
	}
	for name, methods := range testStorageMcpInterfaceMethods(t) {
		if findings := testStorageMcpMethodFindings(methods); len(findings) != 0 {
			t.Errorf("%s holds %v", name, findings)
		}
	}
	// the store's one read passes
	if findings := testStorageMcpMethodFindings([]string{"StorageStatus"}); len(findings) != 0 {
		t.Errorf("the storage status read is found: %v", findings)
	}

	plantedTools := []string{
		"storage_cap_set", "cache_cap", "storage_export", "evs_import", "storage_migrate", "migration_resolve",
		"island_pair", "island_unpair", "pairing_list", "indexer_designate", "store_indexer", "cloud_wizard",
		"holder_move", "quota_raise",
	}
	findings := testStorageMcpToolFindings(plantedTools)
	for _, name := range plantedTools {
		if !slices.ContainsFunc(findings, func(finding string) bool { return strings.HasPrefix(finding, name+" ") }) {
			t.Errorf("a planted tool %s is not found: %v", name, findings)
		}
	}
	plantedMethods := []string{
		"SetStorageCap", "SetCacheCap", "ExportStore", "ImportArchive", "MigrateStore", "ResolveMigration", "PairIsland",
		"UnpairIsland", "DesignateIndexer", "CloudWizard", "ClearCache", "MoveStore", "RetireIsland", "SetHolder",
		"StartPairing",
	}
	findings = testStorageMcpMethodFindings(plantedMethods)
	for _, name := range plantedMethods {
		if !slices.ContainsFunc(findings, func(finding string) bool { return strings.HasPrefix(finding, name+" ") }) {
			t.Errorf("a planted method %s is not found: %v", name, findings)
		}
	}
}

// D-MCP-37 and D-MCP-39 leave storage administration, pairing and the person's own cloud to the person.
// Review additions by name, even when the design and registration change together. A tool called move or
// a method called Join could expose one of these acts without spelling out storage or cloud.
func TestMcpCatalogNamesAreReviewed(t *testing.T) {
	reviewedNames := []string{
		"evs_repos", "evs_find", "evs_list", "evs_history", "evs_read", "evs_rg", "evs_drop_preview", "evs_write", "evs_delete",
		"mail_list", "mail_read", "mail_send", "mail_aliases", "mail_alias_create", "mail_alias_delete",
		"socket_list", "socket_status", "socket_listen", "socket_unlisten",
		"tls_publish", "tls_unpublish",
		"bridge_list", "bridge_forward", "bridge_expose", "bridge_close",
		"dns_records", "dns_set", "dns_delete",
		"team_members", "team_agents", "acl_grants", "acl_check",
		"record_query", "run_coverage", "approval_status", "record_append",
		"directory_list", "directory_requests", "directory_request",
		"run_restore", "search", "search_agents", "search_status",
		"compute_balance", "compute_spend",
		"enclave_list", "enclave_status", "enclave_create", "enclave_stop", "enclave_start", "enclave_delete", "enclave_exec",
		"agent_register", "agent_summary", "agent_list", "agent_find", "agent_send", "agent_broadcast", "agent_inbox", "agent_close",
		"web_search", "listeners_list",
		"calendar_list", "calendar_add", "calendar_update", "calendar_delete",
		"connections_list", "service_call",
		"support_send", "support_list", "support_read",
		// reads one skill's text from the release by name: no store, island, pairing or cloud resource (tools_skill.go)
		"skill_read",
		// finds a skill on this device, or reads one of the person's own from their skills repo; it writes and moves nothing
		// (tools_skill_find.go)
		"skill_find",
		// These name only this member's admitted sessions or their own
		// run threads. No repo, cloud, pairing or storage operation.
		"harness_models", "harness_run", "harness_run_wait", "harness_run_steer", "harness_run_stop",
		// List and file open work in the recorded session folder. Neither tool can finish or drop it.
		"threads_list", "thread_file",
		// An agent's own program in a sandbox, over the folder of one ordinary repo that its caller could write itself.
		"go_build", "go_run",
	}

	// Hold both tables to the reviewed permissions even if they change together.
	reviewedNameTiers := map[string]McpTier{
		"evs_repos":    McpTierRead,
		"threads_list": McpTierRead,
		"thread_file":  McpTierWrite,
	}
	designedNames := map[string]bool{}
	for _, row := range mcpCatalogDesign {
		if !slices.Contains(reviewedNames, row.name) {
			t.Errorf("design tool %q needs D-MCP-37 and D-MCP-39 review", row.name)
		}
		if tier, ok := reviewedNameTiers[row.name]; ok {
			designedNames[row.name] = true
			if row.tier != tier || row.mayAct || row.multiUse {
				t.Errorf("%s must stay at %s without outward actions or multiple uses", row.name, tier)
			}
		}
	}

	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	server := newTestMcpServer(newFakeMcpDaemon(), clock)
	catalog := NewDaemonMcpCatalog(server, nil)
	registeredNames := map[string]bool{}
	for _, entry := range catalog.sorted() {
		if !slices.Contains(reviewedNames, entry.tool.Name) {
			t.Errorf("registered tool %q needs D-MCP-37 and D-MCP-39 review", entry.tool.Name)
		}
		if tier, ok := reviewedNameTiers[entry.tool.Name]; ok {
			registeredNames[entry.tool.Name] = true
			hints := entry.tool.Annotations
			if entry.tier != tier || entry.mayAct || entry.multiUse || hints == nil ||
				hints.ReadOnlyHint != (tier == McpTierRead) || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
				t.Errorf("the registered %s and its hints must stay at %s without outward actions or multiple uses", entry.tool.Name, tier)
			}
		}
	}
	for name := range reviewedNameTiers {
		if !designedNames[name] || !registeredNames[name] {
			t.Errorf("%s missing from the catalog (designed %t, registered %t)", name, designedNames[name], registeredNames[name])
		}
	}

	// Include the methods inherited from McpNetwork. LocalStore opens the daemon's sealed local state. ScanSharedWrite
	// scans a text by the person's redaction list and returns the matches: it opens no store control and no enclave.
	reviewedMethodNames := []string{
		"Status", "Runs", "Spool", "LocalStore",
		"Identity", "PolicyInstalled", "Allow", "RepoKind", "SecretMatcher", "ScanSharedWrite",
	}
	networkType := reflect.TypeFor[McpToolNetwork]()
	for i := range networkType.NumMethod() {
		name := networkType.Method(i).Name
		if !slices.Contains(reviewedMethodNames, name) {
			t.Errorf("McpToolNetwork.%s needs D-MCP-37 and D-MCP-39 review", name)
		}
	}
}
