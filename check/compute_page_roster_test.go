//go:build sidecar_check

// QD-2232 permits one replacement of a read-only host declaration. Both
// builds still read the same signed roster. The page adds session control.
package check

import (
	"go/ast"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest/harnesswaits"
)

// The ordinary js host, its page and native counterpart, and their common reader.
const (
	pageRosterStandIn    = "harness_remote_roster_js.go"
	pageRosterController = "harness_remote_controller.go"
	pageRosterReader     = "harness_remote_roster.go"
)

// An exclusion is valid only with the other half present in the actual page closure.
func (self *repository) pageRosterFindings(t testing.TB, compiled map[string]bool) []string {
	t.Helper()
	excluded := self.settings.sidecarPageExcludedComputeFiles
	if len(excluded) != 1 || strings.TrimSpace(excluded[pageRosterStandIn]) == "" {
		return []string{"only the paired read-only roster may be excluded, with its reason (QD-2232)"}
	}
	files := map[string]*sourceFile{}
	for _, file := range self.sourceFiles(t) {
		if file.packageName != "." || file.isTest {
			continue
		}
		name := filepath.Base(file.path)
		switch name {
		case pageRosterStandIn, pageRosterController, pageRosterReader:
			files[name] = file
		}
		for _, decl := range file.syntax.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || len(fn.Recv.List) != 1 || receiverTypeName(fn.Recv.List[0].Type) != "RemoteHarnessHost" {
				continue
			}
			if fn.Name.Name != "valid" || name != pageRosterStandIn && name != pageRosterController {
				return []string{findingf("%s adds RemoteHarnessHost.%s outside the paired declarations", name, fn.Name.Name)}
			}
		}
	}
	// A minimal module with no remote harness has no stand-in to replace.
	if len(files) == 0 {
		return nil
	}
	if compiled[pageRosterStandIn] || !compiled[pageRosterController] || !compiled[pageRosterReader] {
		return []string{"the page must compile the remote controller and shared roster without the read-only stand-in"}
	}
	for name, constraint := range map[string]string{
		pageRosterStandIn:    "!ios_extension && !sidecar_http && js && !sidecar_page",
		pageRosterController: "!ios_extension && !sidecar_http && (!js || sidecar_page)",
		pageRosterReader:     "!ios_extension && !sidecar_http",
	} {
		file := files[name]
		if file == nil || file.clauseName != "sidecar" || file.constraint == nil || file.constraint.String() != constraint {
			return []string{findingf("the paired roster requires %s with %s", name, constraint)}
		}
	}
	if !rosterChecksHostBeforeBinding(files[pageRosterReader]) {
		return []string{"the shared roster must reject an invalid host before installing it"}
	}
	return append(rosterHostFindings(files[pageRosterStandIn], false), rosterHostFindings(files[pageRosterController], true)...)
}

// Check that both declarations actually face the admission check at the binding boundary.
func rosterChecksHostBeforeBinding(file *sourceFile) bool {
	for _, decl := range file.syntax.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "InstallRemoteHarnessHost" || fn.Recv == nil || len(fn.Recv.List) != 1 || receiverTypeName(fn.Recv.List[0].Type) != "Sidecar" {
			continue
		}
		if fn.Body == nil || len(fn.Body.List) == 0 {
			return false
		}
		guard, ok := fn.Body.List[0].(*ast.IfStmt)
		return ok && guard.Init == nil && guard.Else == nil && len(guard.Body.List) == 1 &&
			harnesswaits.ExpressionText(file.fileSet, guard.Cond) == "!host.valid()" &&
			harnesswaits.ExpressionText(file.fileSet, guard.Body.List[0]) == "return nil, ErrRemoteHarnessUnavailable"
	}
	return false
}

// Keep both sets of callback signatures and their admission predicates independent
// of one another. Changing both sources in the same way cannot bless a new permission.
func rosterHostFindings(file *sourceFile, controller bool) []string {
	name := filepath.Base(file.path)
	fields := map[string]string{
		"Enclaves": "func(context.Context, Id) ([]RemoteHarnessEnclave, error)",
		"Observe":  "func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error)",
		"Watch":    "func(func()) func()",
	}
	condition := "self.Enclaves != nil || self.Observe != nil || self.Watch != nil"
	if controller {
		fields["scheduler"] = "func(context.Context, RemoteHarnessTarget) (*HarnessHostSample, error)"
		fields["enclaveDial"] = "SshDeviceDial"
		fields["shared"] = "bool"
		// told of a target whose link opened, so the device roster reads it as answering; it opens nothing itself
		fields["opened"] = "func(RemoteHarnessTarget)"
		// the connections that commands to one enclave share, each dialed through enclaveDial: it opens nothing itself
		fields["commands"] = "*sshCommandConnections"
		fields["launch"] = "func(context.Context, *harnessAgent, RemoteHarnessTarget) (*HarnessRemoteSession, error)"
		// says whether a device answers before the person is asked for a subagent there (DESIGN-MCP §51.11, D-AG-24). It returns
		// an error or nothing, so it hands no link on
		fields["answers"] = "func(context.Context, RemoteHarnessTarget) error"
		fields["ListAgents"] = "func(context.Context, RemoteHarnessTarget) ([]HarnessManageAgent, error)"
		fields["Manage"] = "func(context.Context, RemoteHarnessTarget) (*HarnessRemoteSessionArgs, error)"
		fields["Open"] = "func(context.Context, RemoteHarnessTarget, Id) (*HarnessRemoteSessionArgs, error)"
		condition = "self.Observe != nil || self.Open == nil && self.Manage == nil && self.ListAgents == nil && self.launch == nil"
	} else if len(file.syntax.Decls) != 3 || len(file.syntax.Imports) != 1 || file.syntax.Imports[0].Name != nil || file.syntax.Imports[0].Path.Value != `"context"` {
		return []string{findingf("%s must contain only the context import, read-only host and its admission check", name)}
	}
	actual := map[string]string{}
	valid := false
	hasContext := false
	for _, spec := range file.syntax.Imports {
		if spec.Name == nil && spec.Path.Value == `"context"` {
			hasContext = true
		}
	}
	for _, decl := range file.syntax.Decls {
		switch item := decl.(type) {
		case *ast.GenDecl:
			if item.Tok != token.TYPE {
				continue
			}
			for _, spec := range item.Specs {
				typed := spec.(*ast.TypeSpec)
				if typed.Name.Name != "RemoteHarnessHost" {
					if !controller {
						return []string{findingf("%s adds another declaration to the read-only host", name)}
					}
					continue
				}
				body, ok := typed.Type.(*ast.StructType)
				if !ok || typed.Assign.IsValid() || typed.TypeParams != nil || len(body.Fields.List) != len(fields) {
					return []string{findingf("%s must keep the exact RemoteHarnessHost fields", name)}
				}
				for _, field := range body.Fields.List {
					if len(field.Names) != 1 || field.Tag != nil {
						return []string{findingf("%s must keep named roster callbacks", name)}
					}
					actual[field.Names[0].Name] = harnesswaits.ExpressionText(file.fileSet, field.Type)
				}
			}
		case *ast.FuncDecl:
			if item.Name.Name != "valid" || item.Recv == nil || len(item.Recv.List) != 1 || receiverTypeName(item.Recv.List[0].Type) != "RemoteHarnessHost" {
				continue
			}
			if item.Body == nil || len(item.Body.List) != 1 {
				return []string{findingf("%s changes RemoteHarnessHost.valid", name)}
			}
			ret, ok := item.Body.List[0].(*ast.ReturnStmt)
			receiver := item.Recv.List[0]
			valid = ok && len(ret.Results) == 1 && harnesswaits.ExpressionText(file.fileSet, ret.Results[0]) == condition &&
				harnesswaits.ExpressionText(file.fileSet, item.Type) == "func() bool" &&
				len(receiver.Names) == 1 && receiver.Names[0].Name == "self" && harnesswaits.ExpressionText(file.fileSet, receiver.Type) == "*RemoteHarnessHost"
		}
	}
	if !hasContext || !maps.Equal(fields, actual) || !valid {
		return []string{findingf("%s changes the reviewed RemoteHarnessHost callbacks or their admission", name)}
	}
	return nil
}

// Exercise the actual declarations and the compiled page combination even
// if a future change were to remove all three from the directory.
func TestComputePageRosterPair(t *testing.T) {
	repository := openThisCheckout(t)
	for _, name := range []string{pageRosterStandIn, pageRosterController, pageRosterReader} {
		if _, err := os.Stat(filepath.Join(repository.moduleDirectory, name)); err != nil {
			t.Fatal(err)
		}
	}
	wantFindings(t, repository.pageLegComputeFindings(t))
}

// Mutate a fresh copy of each host without changing the signed roster, so
// even a trailing extra callback or a control admitted without Observe fails.
func TestComputePageRosterRejectsCapabilityChanges(t *testing.T) {
	fixture := newFixture(t)
	hosts := map[string]string{}
	for _, name := range []string{pageRosterStandIn, pageRosterController, pageRosterReader} {
		data, err := os.ReadFile(filepath.Join("..", name))
		if err != nil {
			t.Fatal(err)
		}
		hosts[name] = string(data)
		fixture.write(name, hosts[name])
	}
	compiled := map[string]bool{pageRosterController: true, pageRosterReader: true}
	wantFindings(t, fixture.open().pageRosterFindings(t, compiled))
	for _, test := range []struct {
		name, file, before, after, want string
	}{
		{name: "opener", file: pageRosterStandIn, before: "struct {", after: "struct {\nOpen func()", want: "exact RemoteHarnessHost fields"},
		{name: "ordinary signature", file: pageRosterStandIn, before: "Watch    func(func()) func()", after: "Watch    func() func()", want: "callbacks or their admission"},
		{name: "controller signature", file: pageRosterController, before: "[]RemoteHarnessEnclave", after: "[]string", want: "callbacks or their admission"},
		{name: "lost controls", file: pageRosterController, before: "ListAgents func", after: "Other func", want: "callbacks or their admission"},
		{name: "answer with a link", file: pageRosterController, before: "answers func(context.Context, RemoteHarnessTarget) error", after: "answers func(context.Context, RemoteHarnessTarget) (*HarnessRemoteSession, error)", want: "callbacks or their admission"},
		{name: "another control", file: pageRosterController, before: "RemoteHarnessHost struct {", after: "RemoteHarnessHost struct {\nforward func(context.Context, RemoteHarnessTarget) error", want: "exact RemoteHarnessHost fields"},
		{name: "answers on the ordinary page", file: pageRosterStandIn, before: "struct {", after: "struct {\nanswers func(context.Context, RemoteHarnessTarget) error", want: "exact RemoteHarnessHost fields"},
		{name: "empty host", file: pageRosterStandIn, before: "self.Watch != nil", after: "self.Watch == nil", want: "callbacks or their admission"},
		{name: "missing observation", file: pageRosterController, before: "self.Open == nil && ", after: "", want: "callbacks or their admission"},
		{name: "unreviewed method", file: "harness_added.go", after: "package sidecar\nfunc (self *RemoteHarnessHost) Open() {}\n", want: "adds RemoteHarnessHost.Open"},
		{name: "unreviewed declaration", file: pageRosterStandIn, before: "package sidecar", after: "package sidecar\nimport _ \"io\"", want: "only the context import"},
		{name: "forwarding host", file: pageRosterStandIn, before: "!ios_extension && ", after: "", want: "paired roster requires"},
		{name: "ordinary control", file: pageRosterController, before: " && (!js || sidecar_page)", after: "", want: "paired roster requires"},
		{name: "binding bypass", file: pageRosterReader, before: "!host.valid()", after: "false", want: "reject an invalid host"},
		{name: "reader off page", file: pageRosterReader, before: "!sidecar_http", after: "!sidecar_http && !sidecar_page", want: "paired roster requires"},
	} {
		if test.before == "" {
			fixture.write(test.file, test.after)
		} else {
			fixture.edit(test.file, test.before, test.after)
		}
		findings := fixture.open().pageRosterFindings(t, compiled)
		if len(findings) != 1 || !strings.Contains(findings[0], test.want) {
			t.Errorf("%s reported %q, want %q", test.name, findings, test.want)
		}
		if original, ok := hosts[test.file]; ok {
			fixture.write(test.file, original)
		} else {
			fixture.remove(test.file)
		}
	}
	compiled[pageRosterStandIn] = true
	wantFindings(t, fixture.open().pageRosterFindings(t, compiled), "the page must compile the remote controller and shared roster")
	delete(compiled, pageRosterStandIn)
	fixture.remove(pageRosterStandIn)
	wantFindings(t, fixture.open().pageRosterFindings(t, compiled), "paired roster requires "+pageRosterStandIn)
}

// The settings entry never substitutes for the actual replacement in the page build.
func TestComputePageRosterRequiresBothFiles(t *testing.T) {
	fixture := newFixture(t)
	fixture.keepLegs(sidecarPageLegName)
	fixture.write(pageRosterStandIn, "//go:build !ios_extension && !sidecar_http && js && !sidecar_page\n\npackage sidecar\n")
	wantFindings(t, fixture.open().pageLegComputeFindings(t),
		"sidecar_page js/wasm does not compile "+pageRosterStandIn,
		"the page must compile the remote controller and shared roster")
	fixture.settings.sidecarPageExcludedComputeFiles[pageRosterStandIn] = "  "
	wantFindings(t, fixture.open().pageLegComputeFindings(t),
		"only the paired read-only roster may be excluded",
		"sidecar_page js/wasm does not compile "+pageRosterStandIn)
}
