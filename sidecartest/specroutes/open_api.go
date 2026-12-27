package specroutes

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var pathParameter = regexp.MustCompile(`\{[^/}]+\}`)

// The operation methods an OpenAPI path item may hold.
var operationMethods = []string{"get", "head", "post", "put", "patch", "delete"}

// One entry of a path item's own `servers:`.
type specServer struct {
	Url string `yaml:"url"`
}

// A spec as these checks read it: its top-level servers, its path items and its components.
type specDocument struct {
	Servers    []specServer
	Paths      map[string]map[string]yaml.Node
	Components map[string]map[string]any
}

// The top of the sidecar module a test runs in: the first directory at or over its own that holds a go.mod.
func moduleDirectory(t testing.TB) string {
	t.Helper()
	directory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(directory, "go.mod")); err == nil {
			return directory
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			t.Fatal("no go.mod at or over the test's directory")
		}
		directory = parent
	}
}

// Where Sidecar's own spec is: URNETWORK_SIDECAR_OPENAPI_SPEC, or else the module's api/sidecar.yml.
func SidecarSpecPath(t testing.TB) string {
	t.Helper()
	if path := os.Getenv("URNETWORK_SIDECAR_OPENAPI_SPEC"); path != "" {
		return path
	}
	return filepath.Join(moduleDirectory(t), "api", "sidecar.yml")
}

// Where the spec of everything else api serves is: URNETWORK_CONNECT_OPENAPI_SPEC, or else api/bringyour.yml of the
// connect checkout beside the module's.
func ConnectSpecPath(t testing.TB) string {
	t.Helper()
	if path := os.Getenv("URNETWORK_CONNECT_OPENAPI_SPEC"); path != "" {
		return path
	}
	return filepath.Join(moduleDirectory(t), "..", "connect", "api", "bringyour.yml")
}

func loadSpec(t testing.TB, path string) *specDocument {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	spec := &specDocument{}
	if err := yaml.Unmarshal(body, spec); err != nil {
		t.Fatal(err)
	}
	return spec
}

// The url of the one server a path item names for itself, or "" where the document's own serve it.
func (self *specDocument) ownServer(t testing.TB, path string) string {
	t.Helper()
	node, ok := self.Paths[path]["servers"]
	if !ok {
		return ""
	}
	var servers []specServer
	if err := node.Decode(&servers); err != nil {
		t.Fatal(err)
	}
	if len(servers) != 1 {
		t.Errorf("%s names %d servers of its own, one host wanted", path, len(servers))
		return ""
	}
	if slices.Contains(self.Servers, servers[0]) {
		return ""
	}
	return servers[0].Url
}

// The operations Sidecar's spec documents on one host of its own, as "METHOD /path", sorted.
func HostOperations(t testing.TB, server string) []string {
	t.Helper()
	spec := loadSpec(t, SidecarSpecPath(t))
	operations := []string{}
	for path, item := range spec.Paths {
		if spec.ownServer(t, path) != server {
			continue
		}
		for method := range item {
			if slices.Contains(operationMethods, method) {
				operations = append(operations, strings.ToUpper(method)+" "+path)
			}
		}
	}
	slices.Sort(operations)
	return operations
}

// The pattern of mux that serves a request for pattern, its path values filled, or "" for none.
func muxMatch(mux *http.ServeMux, pattern string) string {
	method, path, _ := strings.Cut(pattern, " ")
	request := &http.Request{
		Method: method,
		URL:    &url.URL{Path: pathParameter.ReplaceAllString(path, "fixture-value")},
	}
	_, found := mux.Handler(request)
	return found
}

// A pattern with each path value as {}, so the spec's names and the mux's need not agree.
func normalizedPattern(pattern string) string {
	return pathParameter.ReplaceAllString(pattern, "{}")
}

// Checks the operations of Sidecar's spec under a service's own prefix against its serving mux and route patterns.
func Check(t *testing.T, prefix string, mux *http.ServeMux, patterns []string) {
	t.Helper()
	path := SidecarSpecPath(t)
	paths := loadSpec(t, path).Paths
	matched := func(pattern string) string {
		return muxMatch(mux, pattern)
	}

	documented := map[string]string{}
	for path, item := range paths {
		if !strings.HasPrefix(path, prefix) {
			continue
		}
		for method, node := range item {
			if !slices.Contains(operationMethods, method) {
				continue
			}
			var operation struct {
				Status string `yaml:"x-status"`
			}
			if err := node.Decode(&operation); err != nil {
				t.Fatal(err)
			}
			pattern := strings.ToUpper(method) + " " + path
			found := matched(pattern)
			documented[normalizedPattern(pattern)] = operation.Status
			if operation.Status != "planned" &&
				normalizedPattern(pattern) != normalizedPattern(found) {
				t.Errorf("%s is documented as served and matches %q in the mux", pattern, found)
			}
		}
	}
	if len(documented) == 0 {
		t.Fatalf("%s documents no %s operations", path, prefix)
	}
	active := 0
	for _, pattern := range patterns {
		if matched(pattern) != pattern {
			continue
		}
		active += 1
		status, exists := documented[normalizedPattern(pattern)]
		if !exists {
			t.Errorf("%s is registered and missing from %s", pattern, path)
		} else if status == "planned" {
			t.Errorf("%s is registered and still marked planned in %s", pattern, path)
		}
	}
	if active == 0 {
		t.Fatalf("no %s route is active", prefix)
	}
}

// Checks the operations Sidecar's spec documents on server, a host of its own, against the service that serves its whole
// route table there. patterns is the service's whole table, every route of which its mux serves whether its handler is
// built or not, so the two must match both ways: each documented operation is one of patterns and the mux serves it, and
// each pattern is documented on that host. An operation's `x-status: planned` mark may stay while its handler lands, the
// spec leading the handlers, since the mux answers every route of the table either way. TestSpecPair holds every path to
// a host one of these checks names.
func CheckHost(t *testing.T, server string, mux *http.ServeMux, patterns []string) {
	t.Helper()
	path := SidecarSpecPath(t)
	table := map[string]string{}
	for _, pattern := range patterns {
		if found := muxMatch(mux, pattern); found != pattern {
			t.Errorf("%s is in the table and the mux serves it as %q", pattern, found)
		}
		table[normalizedPattern(pattern)] = pattern
	}
	documented := map[string]bool{}
	for _, pattern := range HostOperations(t, server) {
		documented[normalizedPattern(pattern)] = true
		if _, ok := table[normalizedPattern(pattern)]; !ok {
			t.Errorf("%s is documented on %s and is no route of the table", pattern, server)
			continue
		}
		if found := muxMatch(mux, pattern); normalizedPattern(found) != normalizedPattern(pattern) {
			t.Errorf("%s is documented on %s and matches %q in the mux", pattern, server, found)
		}
	}
	if len(documented) == 0 {
		t.Fatalf("%s documents no operation on %s", path, server)
	}
	for normalized, pattern := range table {
		if !documented[normalized] {
			t.Errorf("%s is in the table and missing from %s on %s", pattern, path, server)
		}
	}
}
