//go:build !js

// Every place that starts to read an authorization log, and what it does where the log starts at a base. Old entries are
// deleted (DESIGN §7.9's retention row), so a reader that starts late sees a base before it saw the log that base stands
// for. A reader that opens the config head holds the base to the head's records (config_records_replay.go), and there is
// no setting that leaves it out. A rows-only reader has no key of the config repo, so it takes that base as found: each
// one is here with what holds its answer instead. A new reader needs its line, and so its answer.

package sidecar

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"testing"
)

// What starts a log, by whether it opens the config head.
var configLogStarts = map[string]bool{
	"NewConfigLog": true, "RestoreConfigLog": true, "restoreConfigLogAbove": true,
	"NewConfigLogRowsOnly": false, "RestoreConfigLogRowsOnly": false, "restoreConfigLogRowsOnly": false,
}

var configLogReaders = map[string]string{
	// opens the head
	"(ConfigClient).start": "holds it to the head's records: every device's reader, the apps', ur daemon's, the page's and an enclave's",

	// from the Genesis on, no base before it
	"BootstrapNetwork":                               "there is none: it makes the log",
	"configBootstrapState":                           "there is none: it makes the log",
	"storageMigrationCheckGenesis":                   "reads the Genesis alone",
	"replayCommunityStoreLog":                        "refuses a log that isn't whole",
	"replayIslandRecoveryReadOnly":                   "refuses a log that isn't whole",
	"readConfigStateWhole":                           "says that it can't tell, and the person is told that nobody knows who can let the new device in",
	"(SidecarConfigFollower).trustFirstOwnerGenesis": "reads the Genesis alone",
	"(SidecarConfigFollower).trustFirstUseGenesis":   "reads the Genesis alone",
	"(Sidecar).hostedConfigServed":                   "reads the Genesis alone",

	// rows only: takes the base as found
	"(ConfigSequencer).load":         "api and a home's store: it judged each base when it took it, against the entries before it",
	"(AclGateCache).load":            "a gate beside api, on the log that api judged",
	"verifyConfigAdoptRun":           "a log given back after a loss: the devices that hold its head check it when they read it",
	"(ConfigLog).VerifyContinuation": "goes on from the pin that this store holds",
	"readEnclaveStoreLog":            "takes only the one whose chain ends in the digest of this device's own pin, up to which the device's own reader checked the log, and judges each entry past it",
	"startBundleLog":                 "before the admission: it signs one and believes no role, and the device's own reader checks the log after it",
	"readStorageMergeLog":            "believes no role: it looks for this device's own signature or a paired device's, whose keys it holds",
	"(storageProgramLog).state":      "this computer's own store in another program, which judged each entry when it took it",
	"(Forwarder).judge":              "the iOS extension, which has no memory for it: the app's reader checks, and throws away what the extension made of a refused base",
}

func TestEveryReaderOfALogSaysWhatItDoesAtAFirstBase(t *testing.T) {
	found := []string{}
	for _, path := range rootGoFiles(t) {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Body == nil {
				continue
			}
			if _, is := configLogStarts[function.Name.Name]; is {
				continue
			}
			name := function.Name.Name
			if function.Recv != nil {
				name = "(" + testReceiverName(function.Recv.List[0].Type) + ")." + name
			}
			ast.Inspect(function.Body, func(node ast.Node) bool {
				if used, ok := node.(*ast.Ident); ok {
					if _, is := configLogStarts[used.Name]; is && !slices.Contains(found, name) {
						found = append(found, name)
					}
				}
				return true
			})
		}
	}
	for _, name := range found {
		if configLogReaders[name] == "" {
			t.Errorf("%s starts to read a log: say here what it does where the log starts at a base", name)
		}
	}
	for name := range configLogReaders {
		if !slices.Contains(found, name) {
			t.Errorf("%s starts no log any more: take its line out here", name)
		}
	}
}

func testReceiverName(expression ast.Expr) string {
	switch expression := expression.(type) {
	case *ast.StarExpr:
		return testReceiverName(expression.X)
	case *ast.IndexExpr:
		return testReceiverName(expression.X)
	case *ast.Ident:
		return expression.Name
	}
	return ""
}
