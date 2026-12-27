package switches

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Everything the core starts with turned off, and why each is no finished thing that waits unseen. Whatever is finished
// is on, for everybody, from the first release. A line leaves this list in the change that turns its setting on or takes
// it out, and a new line needs its reason.
var closedInTheCore = map[string]string{
	// what a host is, which the program that starts it says
	". ConfigClientSettings.RetainFullTail":            "a desktop, a server and a store's own device set it",
	". DaemonClientSettings.ContainerSocket":           "an agents' container in an enclave sets it",
	". EnclaveSettings.AlwaysOn":                       "a daemon that the system keeps running sets it",
	". EvsSettings.MapperMobile":                       "a phone sets it",
	". EvsSettings.SubscribeWakesOnly":                 "a phone sets it",
	". GitSettings.CloneLazy":                          "a phone sets it",
	". InferSettings.BrowserTab":                       "ur.io's page sets it",
	". SidecarConfigFollowerSettings.TrustFirstUse":    "ur's first sign-in sets it, and the person compares the number",
	". SidecarLocalSettings.EgressOnly":                "a cloud computer and an enclave set it",
	". SidecarSearchSettings.RemoteAsk":                "an app sets it; a daemon answers its apps and asks nobody",
	". SidecarSettings.RetainFullAuthLog":              "a desktop sets it",
	". SmtpSenderSettings.ProverMeasureOnSend":         "ur.io's page sets it",
	"device BridgeSettings.EgressSpecOff":              "false is on: the exit that a network names is used",
	"device BridgeSettings.EnclaveEgressNone":          "an enclave sets it, and only makes less leave it",
	"evsservice EvsSettings.LocalStoreRoutes":          "a device that holds its network's storage sets it",
	"evsservice QuotaGateSettings.OverLimitEveryCheck": "a device that holds its network's storage sets it",
	"goappengine Settings.Interpret":                   "a system that can't compile sets it",

	// somebody chooses it, or a file opens it on release day
	". SidecarDirectorySettings.AnnounceUnasked":              "whoever ran an agent chooses what their team sees",
	". SupportNetworkSettings.Paused":                         "false is on: the brake for our own support network",
	"computeservice ComputeTeeBrokerSettings.ChargeBrokenOff": "false is for the person: an answer that the seller broke off costs nothing",
	"dnsservice DnsDelegatedSettings.Enabled":                 "dns.yml opens it",
	"searchsigner SearchSignerSettings.Enabled":               "searchsigner.yml opens it",

	// only a test sets it
	". HarnessSettings.unmeasuredContainer": "a test's",
	"smtpproof ProverSettings.ForceData":    "a test's",

	// it waits for somebody outside
	". ComputePolicyEnclaveAuditPassed":                         "the outside audit; until then each enclave's text says that it is pending",
	". ComputePolicyExternalAuditPassed":                        "the outside audit; until then each text says that it is pending",
	". ComputePolicyBuildSettings.CloudEndorsementSignable":     "a launch endorsement of Google's own that this reader has read",
	". CloudGcpSettings.SecureBoot":                             "the release's image, once it starts under Secure Boot",
	". googlePlanReleaseEnabled":                                "Google, whose terms let no other app use a person's plan",
	"cli urInstallSettings.grokTui":                             "a passing run with a pinned release of Grok's own terminal program; Grok itself is on",
	"computeservice ComputeBrokerSettings.BeaconEnabled":        "a passing look at a seller that answers through beacons; a nonce for each device serves until then",
	"computeservice ComputeChutesProviderSettings.UsdcFallback": "nobody: Chutes is paid through its deposit, and the two ways exclude each other",
	"evsservice EvacuatorSettings.SetAsideDeletedRepos":         "counsel, who says whether a copy is as good as the original",

	// another change turns it on or takes it out before the release
	". AclPrefixSettings.Enabled":                  "rights folder by folder",
	". BridgeComponentSettings.AutoAddressEnabled": "the check of what an open web page can read of the address (§22.9)",
	". PlanSettings.SignInOn":                      "a person's own ChatGPT or Grok plan",
	". ProgramSettings.EvalDrafts":                 "drafts of a program's changes, and teaching a library",
	". SidecarProtocolSettings.EnablePeerP2p":      "direct connections between a person's own devices",
	"device BridgeSettings.LinkAllowDirect":        "direct connections between a person's own devices",
	". SidecarStorageSettings.Format2":             "the one storage format, which leaves no switch",
	". SidecarStorageSettings.Format2Drop":         "the one storage format, which leaves no switch",
	". SidecarStorageSettings.Format2Purge":        "the one storage format, which leaves no switch",
	". StorageGatesSettings.Format2":               "the one storage format, which leaves no switch",
	"gkmservice GkmServiceSettings.DraftMls":       "nothing: the code goes, since key deliveries are the one standard",
}

func TestEverythingClosedInTheCoreHasItsReason(t *testing.T) {
	found, err := Closed(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if len(found) == 0 {
		t.Fatal("no source was read")
	}
	unlisted, stale := Compare(found, closedInTheCore)
	for _, name := range unlisted {
		t.Errorf("%s starts turned off: turn it on, or say here what it waits for", name)
	}
	for _, name := range stale {
		t.Errorf("%s is on or gone: take its line out here", name)
	}
}

// Each way that something is off counts, and none that only tells of a platform or of a test.
func TestClosedFindsEachWayToBeOff(t *testing.T) {
	root := t.TempDir()
	for path, source := range map[string]string{
		"a.go": `package a
type ASettings struct {
	On, Off, Unsaid bool
	Count int
	Inner *InnerSettings
}
type InnerSettings struct{ Deep bool }
func DefaultASettings() *ASettings {
	return &ASettings{On: true, Off: false, Inner: &InnerSettings{}}
}
// made by nobody's default, so a caller says it, but for a gate's Enabled
type CallSettings struct{ Asked bool }
type GateSettings struct{ Enabled, Other bool }
const finished = false
var open = true
func other() { closed := false; _ = closed }
`,
		"leg_linux.go":        "//go:build linux\n\npackage a\n\nconst leg = false\n",
		"leg_other.go":        "//go:build !linux\n\npackage a\n\nconst leg = true\n",
		"tagged.go":           "//go:build !sidecar_http\n\npackage a\n\nconst released = false\n",
		"a_test.go":           "package a\n\nconst inTest = false\n",
		"b/b.go":              "package b\n\ntype BSettings struct{ Off bool }\n\nfunc defaultBSettings() BSettings { return BSettings{} }\n",
		"skipped/s.go":        "package s\n\nconst away = false\n",
		"third_party/x/x.go":  "package x\n\nconst theirs = false\n",
		"sidecartest/fake.go": "package sidecartest\n\nconst fake = false\n",
	} {
		file := filepath.Join(root, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(source), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	found, err := Closed(root, "skipped")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{". ASettings.Off", ". ASettings.Unsaid", ". GateSettings.Enabled", ". InnerSettings.Deep", ". finished", ". released", "b BSettings.Off"}
	if !slices.Equal(found, want) {
		t.Errorf("found %q, want %q", found, want)
	}
	unlisted, stale := Compare(found, map[string]string{". ASettings.Off": "a reason", ". finished": "", ". gone": "a reason"})
	if !slices.Equal(unlisted, want[1:]) || !slices.Equal(stale, []string{". gone"}) {
		t.Errorf("unlisted %q, stale %q", unlisted, stale)
	}
}
