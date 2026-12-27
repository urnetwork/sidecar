//go:build sidecar_check

// The analyzer keeps every support log write in this repository tied to the registry (DESIGN-COMPUTE §28.7).
// Fields must be direct calls to the code's declared constructors. The SDK checks its own writes against the
// same generated tables.

package check

import (
	"fmt"
	"go/ast"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest/supportregistry"
)

// The name an expression is: an identifier, or a selector's name, with its package's name, or "" for neither.
func supportLogExpressionName(expression ast.Expr) string {
	switch typed := expression.(type) {
	case *ast.Ident:
		return typed.Name
	case *ast.SelectorExpr:
		return typed.Sel.Name
	case *ast.ParenExpr:
		return supportLogExpressionName(typed.X)
	}
	return ""
}

// Every write to the support log, in every non-test file of every module, held to the registry: the analyzer.
func (self *repository) supportLogEventFindings(t testing.TB) []string {
	t.Helper()
	registry, findings := self.supportLogRegistry()
	if 0 < len(findings) {
		return findings
	}
	codeFields := map[string][]string{}
	constructors := map[string]bool{}
	trustedFiles := []string{"support_log.go", "support_log_bundle.go"}
	if registry != nil {
		trustedFiles = append(trustedFiles, registry.GeneratedPaths()...)
		for _, field := range registry.Common.Definitions.Fields {
			constructors[supportregistry.FieldConstructorName(field.Name)] = true
		}
		for component, part := range registry.Components {
			for _, code := range part.Codes {
				fields := make([]string, 0, len(code.Fields))
				for _, field := range code.Fields {
					fields = append(fields, supportregistry.FieldConstructorName(field))
				}
				codeFields[supportregistry.CodeName(component, code.Code)] = fields
			}
			for _, field := range part.Definitions.Fields {
				constructors[supportregistry.FieldConstructorName(field.Name)] = true
			}
		}
	}
	internalBuilders := []string{
		"supportLogEnumField", "supportLogCountField", "supportLogDurationField", "supportLogSizeField",
		"supportLogVersionField", "supportLogBooleanField", "supportLogTokenField",
	}
	for _, file := range self.sourceFiles(t) {
		if file.isTest {
			continue
		}
		implementation := file.packageName == "." && slices.Contains(trustedFiles, filepath.Base(file.path))
		at := func(node ast.Node) string {
			return fmt.Sprintf("%s:%d", self.displayPath(file.path), file.fileSet.Position(node.Pos()).Line)
		}
		// each constructor call that is a direct field of a checked write, which a pass below then allows
		checked := map[ast.Node]bool{}
		check := func(call *ast.CallExpr, codeIndex int) {
			codeName := supportLogExpressionName(call.Args[codeIndex])
			declared, ok := codeFields[codeName]
			if !ok {
				findings = append(findings, findingf("%s: a support log write names %s, which is no code support/registry/ declares", at(call), codeName))
				return
			}
			fieldExpressions := call.Args[codeIndex+1:]
			if call.Ellipsis.IsValid() {
				findings = append(findings, findingf("%s: %s's write spreads its fields: each must be a constructor call the analyzer reads", at(call), codeName))
				return
			}
			if len(fieldExpressions) == 1 {
				if literal, ok := fieldExpressions[0].(*ast.CompositeLit); ok {
					if _, list := literal.Type.(*ast.ArrayType); list {
						// the support log's own events, through encodeEvent's []SupportLogField
						fieldExpressions = literal.Elts
					}
				}
			}
			for _, expression := range fieldExpressions {
				fieldCall, ok := expression.(*ast.CallExpr)
				name := ""
				if ok {
					name = supportLogExpressionName(fieldCall.Fun)
				}
				if !ok || !slices.Contains(declared, name) {
					findings = append(findings, findingf("%s: %s's write passes a field that is no constructor %s declares", at(expression), codeName, codeName))
					continue
				}
				checked[fieldCall] = true
			}
		}
		ast.Inspect(file.syntax, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			for i, argument := range call.Args {
				if strings.HasPrefix(supportLogExpressionName(argument), "SupportLogCode") {
					if _, isConstant := codeFields[supportLogExpressionName(argument)]; isConstant || strings.HasPrefix(supportLogExpressionName(call.Fun), "Event") || supportLogExpressionName(call.Fun) == "encodeEvent" {
						check(call, i)
					}
					break
				}
			}
			return true
		})
		ast.Inspect(file.syntax, func(node ast.Node) bool {
			switch typed := node.(type) {
			case *ast.CallExpr:
				name := supportLogExpressionName(typed.Fun)
				switch {
				case constructors[name] && !checked[typed]:
					findings = append(findings, findingf("%s: %s builds a field away from a support log write, where the analyzer cannot hold it to a code", at(typed), name))
				case slices.Contains(internalBuilders, name) && !implementation:
					findings = append(findings, findingf("%s: %s is the support log's own builder, which only the generated constructors call", at(typed), name))
				}
			case *ast.CompositeLit:
				if supportLogExpressionName(typed.Type) == "SupportLogField" && !implementation {
					findings = append(findings, findingf("%s: a SupportLogField literal, which only the generated constructors build", at(typed)))
				}
			}
			return true
		})
	}
	slices.Sort(findings)
	return findings
}

// Every write to the support log in this repository passes a code constant and the constructors it declares.
func TestSupportLogEventsAreDeclared(t *testing.T) {
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	failFindings(t, "support log", repository.supportLogEventFindings(t))
}

func TestSupportLogEventsPassAPlantedCleanWrite(t *testing.T) {
	repository := plantSupportLogWrite(t, "\tlog.Event(SupportLogCodeDaemonStopped, SupportLogFieldStopReason(SupportLogStopReasonIdle), SupportLogFieldRun(id))")
	wantFindings(t, repository.supportLogEventFindings(t))
}

func TestSupportLogEventsPassACodeWithNoFields(t *testing.T) {
	repository := plantSupportLogWrite(t, "\tlog.Event(SupportLogCodeAppStarted)")
	wantFindings(t, repository.supportLogEventFindings(t))
}

func TestSupportLogEventsFailOnAFieldTheCodeDoesNotDeclare(t *testing.T) {
	repository := plantSupportLogWrite(t, "\tlog.Event(SupportLogCodeDaemonStarted, SupportLogFieldRun(id))")
	wantFindings(t, repository.supportLogEventFindings(t),
		"daemon_planted.go:4: SupportLogCodeDaemonStarted's write passes a field that is no constructor SupportLogCodeDaemonStarted declares",
		"daemon_planted.go:4: SupportLogFieldRun builds a field away from a support log write")
}

func TestSupportLogEventsFailOnAFieldThatIsNoConstructor(t *testing.T) {
	repository := plantSupportLogWrite(t, "\tlog.Event(SupportLogCodeDaemonStarted, fields[0])")
	wantFindings(t, repository.supportLogEventFindings(t), "daemon_planted.go:4: SupportLogCodeDaemonStarted's write passes a field that is no constructor")
}

func TestSupportLogEventsFailOnASpread(t *testing.T) {
	repository := plantSupportLogWrite(t, "\tlog.Event(SupportLogCodeDaemonStarted, fields...)")
	wantFindings(t, repository.supportLogEventFindings(t), "daemon_planted.go:4: SupportLogCodeDaemonStarted's write spreads its fields")
}

func TestSupportLogEventsFailOnACodeTheRegistryDoesNotDeclare(t *testing.T) {
	repository := plantSupportLogWrite(t, "\tlog.Event(SupportLogCodeDaemonCrashed, SupportLogFieldCount(1))")
	wantFindings(t, repository.supportLogEventFindings(t),
		"daemon_planted.go:4: SupportLogFieldCount builds a field away from a support log write",
		"daemon_planted.go:4: a support log write names SupportLogCodeDaemonCrashed, which is no code")
}

func TestSupportLogEventsFailOnAFieldBuiltAwayFromItsWrite(t *testing.T) {
	repository := plantSupportLogWrite(t, "\tfield := SupportLogFieldCount(3)\n\tlog.Event(SupportLogCodeDaemonStarted, field)")
	wantFindings(t, repository.supportLogEventFindings(t),
		"daemon_planted.go:4: SupportLogFieldCount builds a field away from a support log write",
		"daemon_planted.go:5: SupportLogCodeDaemonStarted's write passes a field that is no constructor")
}

func TestSupportLogEventsFailOnAFieldLiteral(t *testing.T) {
	repository := plantSupportLogWrite(t, "\tlog.Event(SupportLogCodeDaemonStarted, SupportLogField{})")
	wantFindings(t, repository.supportLogEventFindings(t),
		"daemon_planted.go:4: SupportLogCodeDaemonStarted's write passes a field that is no constructor",
		"daemon_planted.go:4: a SupportLogField literal")
}

func TestSupportLogEventsFailOnAnInternalBuilder(t *testing.T) {
	repository := plantSupportLogWrite(t, "\tlog.Event(SupportLogCodeDaemonStarted, supportLogCountField(1, 2))")
	wantFindings(t, repository.supportLogEventFindings(t),
		"daemon_planted.go:4: SupportLogCodeDaemonStarted's write passes a field that is no constructor",
		"daemon_planted.go:4: supportLogCountField is the support log's own builder")
}
