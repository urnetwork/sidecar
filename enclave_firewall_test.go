//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Where the firewall's goldens live, one per mode and container set.
const testEnclaveFirewallGoldenPath = "testdata/enclave/firewall"

// The agents' and edit containers' veths as ENC-M14-13's defaults make them.
func testEnclaveFirewallContainers() []*EnclaveContainerNetwork {
	return []*EnclaveContainerNetwork{
		{
			MachineName: "ur-agents", HostInterface: "ve-ur-agents", ContainerInterface: "host0",
			HostPrefix: netip.MustParsePrefix("10.88.0.1/30"), ContainerAddress: netip.MustParseAddr("10.88.0.2"), DnsPort: 53,
		},
		{
			MachineName: "ur-edit", HostInterface: "ve-ur-edit", ContainerInterface: "host0",
			HostPrefix: netip.MustParsePrefix("10.88.0.5/30"), ContainerAddress: netip.MustParseAddr("10.88.0.6"), DnsPort: 53,
		},
	}
}

// A system that applies a script by keeping its table's listing as the kernel would print it back: the rendering
// itself, with nft's blank lines between chains, unless a test makes it fail or lie.
type testEnclaveFirewallSystem struct {
	stateLock sync.Mutex
	scripts   []string
	listing   string
	applyErr  error
	listErr   error
	// changes what the read back shows, as a kernel holding another table would
	lie func(listing string) string
}

func (self *testEnclaveFirewallSystem) Apply(ctx context.Context, script string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := ctx.Err(); err != nil {
		// nft is ended with its caller
		return err
	}
	self.scripts = append(self.scripts, script)
	if self.applyErr != nil {
		return self.applyErr
	}
	// the script's table, past its create and delete lines
	lines := strings.SplitN(script, "\n", 3)
	self.listing = lines[2]
	return nil
}

func (self *testEnclaveFirewallSystem) List(ctx context.Context, family string, table string) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.listErr != nil {
		return "", self.listErr
	}
	if self.listing == "" {
		return "", ErrEnclaveFirewallAbsent
	}
	listing := self.listing
	if self.lie != nil {
		listing = self.lie(listing)
	}
	return listing, nil
}

// Each mode's table, with no container and with both admitted, held to its golden; TCP 25 refused outbound and
// forwarded in every one; only direct opens the host interfaces, and only direct's containers leave anywhere but the
// tun, with a connection opened under it too; the host interfaces take nothing but replies in every mode (§11.8,
// D-ENC-3, IC-8).
func TestEnclaveFirewallRuleset(t *testing.T) {
	settings := DefaultEnclaveFirewallSettings()
	regenerate := os.Getenv("SIDECAR_REGENERATE_ENCLAVE_FIREWALL") != ""
	for _, mode := range EnclaveEgressModes {
		for _, withContainers := range []bool{false, true} {
			plan := &EnclaveFirewallPlan{TunInterface: "ur-ur", Mode: mode}
			name := string(mode) + ".nft"
			if withContainers {
				plan.Containers = testEnclaveFirewallContainers()
				name = string(mode) + "-containers.nft"
			}
			ruleset, err := EnclaveFirewallRuleset(plan, settings)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			goldenPath := filepath.Join(testEnclaveFirewallGoldenPath, name)
			if regenerate {
				if err := os.WriteFile(goldenPath, []byte(ruleset), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			golden, err := os.ReadFile(goldenPath)
			if err != nil {
				t.Fatalf("%s: %v (SIDECAR_REGENERATE_ENCLAVE_FIREWALL=1 writes it)", name, err)
			}
			if ruleset != string(golden) {
				t.Errorf("%s differs from its golden:\n%s", name, ruleset)
			}
			lines := enclaveFirewallListingLines(ruleset)
			chainOf := map[string][]string{}
			chain := ""
			for _, line := range lines {
				if strings.HasPrefix(line, "chain ") {
					chain = strings.Fields(line)[1]
					continue
				}
				chainOf[chain] = append(chainOf[chain], line)
			}
			if !slices.Contains(chainOf["output"], "tcp dport 25 drop") || !slices.Contains(chainOf["forward"], "tcp dport 25 drop") {
				t.Errorf("%s does not refuse TCP 25 out and forwarded", name)
			}
			// 25 is refused before anything accepts it
			if index := slices.Index(chainOf["output"], "tcp dport 25 drop"); index != 2 {
				t.Errorf("%s refuses TCP 25 at output rule %d, after an accept", name, index)
			}
			for _, chainName := range []string{"input", "forward", "output"} {
				if !strings.Contains(chainOf[chainName][0], "policy drop") {
					t.Errorf("%s's %s chain does not drop by policy", name, chainName)
				}
			}
			openOutput := slices.Contains(chainOf["output"], "accept")
			if openOutput != (mode == EnclaveEgressDirect) {
				t.Errorf("%s opens the host interface to everything: %t", name, openOutput)
			}
			for _, line := range chainOf["input"] {
				if strings.Contains(line, "accept") && !strings.Contains(line, "iifname") && !strings.Contains(line, "ct state") &&
					!strings.Contains(line, "dport 68") && !strings.Contains(line, "nd-") {
					t.Errorf("%s's input accepts something on the host interface: %q", name, line)
				}
			}
			// what was opened under direct is not let on, either way, by its connection's state alone
			for _, line := range chainOf["forward"] {
				if mode != EnclaveEgressDirect && strings.HasSuffix(line, "accept") && !strings.Contains(line, `ifname "ur-ur"`) {
					t.Errorf("%s forwards past the tun: %q", name, line)
				}
			}
			if withContainers {
				for _, network := range plan.Containers {
					veth := `"` + network.HostInterface + `"`
					sourceRule := "iifname " + veth + " ip saddr != " + network.ContainerAddress.String() + " drop"
					if !slices.Contains(chainOf["forward"], sourceRule) {
						t.Errorf("%s does not hold %s to its own source", name, network.HostInterface)
					}
					anywhere := slices.Index(chainOf["forward"], "iifname "+veth+" accept")
					if (0 <= anywhere) != (mode == EnclaveEgressDirect) {
						t.Errorf("%s lets %s's container out past the tun: %d", name, network.HostInterface, anywhere)
					}
					for _, other := range plan.Containers {
						crossing := "iifname " + veth + ` oifname "` + other.HostInterface + `" accept`
						if other != network && slices.Contains(chainOf["forward"], crossing) {
							t.Errorf("%s lets one container into another's veth", name)
						}
						guard := slices.Index(chainOf["forward"], "iifname "+veth+` oifname "`+other.HostInterface+`" drop`)
						if other != network && 0 <= anywhere && (guard < 0 || anywhere < guard) {
							t.Errorf("%s does not keep %s's container out of %s before its direct rule", name, network.HostInterface, other.HostInterface)
						}
					}
				}
			}
		}
	}
}

// A plan the firewall cannot render refuses before anything is applied: a name nft cannot take as written, a container
// address outside its veth's prefix, a veth named twice, no mark.
func TestEnclaveFirewallRefusesBadPlans(t *testing.T) {
	settings := DefaultEnclaveFirewallSettings()
	containers := testEnclaveFirewallContainers()
	for name, plan := range map[string]*EnclaveFirewallPlan{
		"quote in the tun's name":      {TunInterface: `ur"; flush ruleset; "`, Mode: EnclaveEgressAuto},
		"tun name too long":            {TunInterface: "ur-0123456789abcdef", Mode: EnclaveEgressAuto},
		"no mode":                      {TunInterface: "ur-ur"},
		"address outside its prefix":   {TunInterface: "ur-ur", Mode: EnclaveEgressAuto, Containers: []*EnclaveContainerNetwork{{HostInterface: "ve-x", HostPrefix: containers[0].HostPrefix, ContainerAddress: netip.MustParseAddr("10.88.0.9"), DnsPort: 53}}},
		"address the host end's":       {TunInterface: "ur-ur", Mode: EnclaveEgressAuto, Containers: []*EnclaveContainerNetwork{{HostInterface: "ve-x", HostPrefix: containers[0].HostPrefix, ContainerAddress: netip.MustParseAddr("10.88.0.1"), DnsPort: 53}}},
		"veth twice":                   {TunInterface: "ur-ur", Mode: EnclaveEgressAuto, Containers: []*EnclaveContainerNetwork{containers[0], containers[0]}},
		"veth named as the tun":        {TunInterface: "ve-ur-agents", Mode: EnclaveEgressAuto, Containers: []*EnclaveContainerNetwork{containers[0]}},
		"IPv6 container":               {TunInterface: "ur-ur", Mode: EnclaveEgressAuto, Containers: []*EnclaveContainerNetwork{{HostInterface: "ve-x", HostPrefix: netip.MustParsePrefix("2001:db8::1/64"), ContainerAddress: netip.MustParseAddr("2001:db8::2"), DnsPort: 53}}},
		"no DNS port":                  {TunInterface: "ur-ur", Mode: EnclaveEgressAuto, Containers: []*EnclaveContainerNetwork{{HostInterface: "ve-x", HostPrefix: containers[0].HostPrefix, ContainerAddress: containers[0].ContainerAddress}}},
		"no container network at all":  {TunInterface: "ur-ur", Mode: EnclaveEgressAuto, Containers: []*EnclaveContainerNetwork{nil}},
		"veth name with a space":       {TunInterface: "ur-ur", Mode: EnclaveEgressAuto, Containers: []*EnclaveContainerNetwork{{HostInterface: "ve x", HostPrefix: containers[0].HostPrefix, ContainerAddress: containers[0].ContainerAddress, DnsPort: 53}}},
		"veth named lo, loopback's":    {TunInterface: "ur-ur", Mode: EnclaveEgressAuto, Containers: []*EnclaveContainerNetwork{{HostInterface: "lo", HostPrefix: containers[0].HostPrefix, ContainerAddress: containers[0].ContainerAddress, DnsPort: 53}}},
		"a mode the firewall knows no": {TunInterface: "ur-ur", Mode: "open"},
	} {
		if _, err := EnclaveFirewallRuleset(plan, settings); !errors.Is(err, ErrEnclaveFirewallPlan) {
			t.Errorf("%s: %v", name, err)
		}
	}
	noMark := DefaultEnclaveFirewallSettings()
	noMark.TransportMark = 0
	if _, err := EnclaveFirewallRuleset(&EnclaveFirewallPlan{TunInterface: "ur-ur", Mode: EnclaveEgressAuto}, noMark); !errors.Is(err, ErrEnclaveFirewallPlan) {
		t.Errorf("no mark: %v", err)
	}
	system := &testEnclaveFirewallSystem{}
	firewall := NewEnclaveHostFirewall(&EnclaveHostFirewallArgs{System: system})
	if err := firewall.Install(context.Background(), &EnclaveFirewallPlan{TunInterface: `bad"name`, Mode: EnclaveEgressAuto}); !errors.Is(err, ErrEnclaveFirewallPlan) {
		t.Fatalf("install of a bad plan: %v", err)
	}
	if len(system.scripts) != 0 {
		t.Errorf("a bad plan applied %d scripts", len(system.scripts))
	}
}

// The firewall fails closed: an install that does not apply, does not read back, or reads back as another table leaves
// it failed, and then no container is admitted, so no container starts (the container system asks first), and no mode
// switches; a rewrite that fails puts the closed table back before it fails (§11.8's fail-closed rules).
func TestEnclaveFirewallFailsClosed(t *testing.T) {
	ctx := context.Background()
	containers := testEnclaveFirewallContainers()
	for name, fault := range map[string]func(system *testEnclaveFirewallSystem){
		"apply":     func(system *testEnclaveFirewallSystem) { system.applyErr = errors.New("nft: syntax error") },
		"read back": func(system *testEnclaveFirewallSystem) { system.listErr = errors.New("nft: permission denied") },
		"absent":    func(system *testEnclaveFirewallSystem) { system.lie = func(string) string { return "" } },
		"another table": func(system *testEnclaveFirewallSystem) {
			system.lie = func(listing string) string { return strings.Replace(listing, "policy drop", "policy accept", 1) }
		},
		"a rule dropped": func(system *testEnclaveFirewallSystem) {
			system.lie = func(listing string) string { return strings.Replace(listing, "\t\ttcp dport 25 drop\n", "", 1) }
		},
		"a rule appended": func(system *testEnclaveFirewallSystem) {
			system.lie = func(listing string) string { return listing + "\t\taccept\n" }
		},
	} {
		system := &testEnclaveFirewallSystem{}
		fault(system)
		firewall := NewEnclaveHostFirewall(&EnclaveHostFirewallArgs{System: system})
		err := firewall.Install(ctx, &EnclaveFirewallPlan{TunInterface: "ur-ur", Mode: EnclaveEgressNone})
		if !errors.Is(err, ErrEnclaveFirewallFailed) {
			t.Errorf("%s: install answered %v", name, err)
			continue
		}
		if _, err := firewall.Installed(); !errors.Is(err, ErrEnclaveFirewallFailed) {
			t.Errorf("%s: the firewall reads installed: %v", name, err)
		}
		if err := firewall.AdmitContainer(ctx, containers[0]); !errors.Is(err, ErrEnclaveFirewallFailed) {
			t.Errorf("%s: a container was admitted: %v", name, err)
		}
		if err := firewall.SetMode(ctx, EnclaveEgressDirect); !errors.Is(err, ErrEnclaveFirewallFailed) {
			t.Errorf("%s: the mode switched: %v", name, err)
		}
		// the container system starts no container the firewall does not admit: its runtime never runs
		containerSystem := &enclaveContainerTestSystem{t: t, leaderPolls: 2, terminates: true}
		container, err := NewEnclaveContainer(&EnclaveContainerArgs{Role: EnclaveContainerRoleAgents, Firewall: firewall, System: containerSystem})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := container.Start(ctx); err == nil || slices.Contains(containerSystem.noted(), "start") {
			t.Errorf("%s: a container started behind a failed firewall: %v, %v", name, err, containerSystem.noted())
		}
	}

	// a rewrite that fails after an install held: the closed table is applied again, and the firewall is failed
	system := &testEnclaveFirewallSystem{}
	firewall := NewEnclaveHostFirewall(&EnclaveHostFirewallArgs{System: system})
	if err := firewall.Install(ctx, &EnclaveFirewallPlan{TunInterface: "ur-ur", Mode: EnclaveEgressNone}); err != nil {
		t.Fatal(err)
	}
	if err := firewall.AdmitContainer(ctx, containers[0]); err != nil {
		t.Fatal(err)
	}
	system.lie = func(listing string) string {
		if strings.Contains(listing, "\t\taccept\n") {
			// direct's table reads back as another
			return strings.Replace(listing, "\t\taccept\n", "", 1)
		}
		return listing
	}
	if err := firewall.SetMode(ctx, EnclaveEgressDirect); !errors.Is(err, ErrEnclaveFirewallFailed) {
		t.Fatalf("a direct table that did not read back: %v", err)
	}
	closed, err := EnclaveFirewallRuleset(&EnclaveFirewallPlan{TunInterface: "ur-ur", Mode: EnclaveEgressNone}, DefaultEnclaveFirewallSettings())
	if err != nil {
		t.Fatal(err)
	}
	if last := system.scripts[len(system.scripts)-1]; !strings.HasSuffix(last, closed) {
		t.Errorf("the last script is not the closed table:\n%s", last)
	}
	if err := firewall.AdmitContainer(ctx, containers[1]); !errors.Is(err, ErrEnclaveFirewallFailed) {
		t.Errorf("a container admitted after a failed rewrite: %v", err)
	}
}

// A caller that ends in a rewrite leaves the closed table in the kernel, never the one before, whatever that let out.
func TestEnclaveFirewallClosesAfterItsCaller(t *testing.T) {
	system := &testEnclaveFirewallSystem{}
	firewall := NewEnclaveHostFirewall(&EnclaveHostFirewallArgs{System: system})
	if err := firewall.Install(t.Context(), &EnclaveFirewallPlan{TunInterface: "ur-ur", Mode: EnclaveEgressDirect}); err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := firewall.SetMode(ended, EnclaveEgressNone); !errors.Is(err, ErrEnclaveFirewallFailed) || !errors.Is(err, context.Canceled) {
		t.Errorf("a switch whose caller ended: %v", err)
	}
	closed, err := EnclaveFirewallRuleset(&EnclaveFirewallPlan{TunInterface: "ur-ur", Mode: EnclaveEgressNone}, DefaultEnclaveFirewallSettings())
	if err != nil {
		t.Fatal(err)
	}
	if last := system.scripts[len(system.scripts)-1]; !strings.HasSuffix(last, closed) {
		t.Errorf("the table left in force is not the closed one:\n%s", last)
	}
}

// A container's veth is admitted and withdrawn by rewriting the whole table, each change read back before it answers,
// and a mode switch keeps the containers admitted; no build system means no install.
func TestEnclaveFirewallAdmitsAndSwitches(t *testing.T) {
	ctx := context.Background()
	system := &testEnclaveFirewallSystem{}
	firewall := NewEnclaveHostFirewall(&EnclaveHostFirewallArgs{System: system})
	containers := testEnclaveFirewallContainers()
	if err := firewall.AdmitContainer(ctx, containers[0]); !errors.Is(err, ErrEnclaveFirewallFailed) {
		t.Fatalf("a container admitted before an install: %v", err)
	}
	if err := firewall.Install(ctx, &EnclaveFirewallPlan{TunInterface: "ur-ur", Mode: EnclaveEgressNone}); err != nil {
		t.Fatal(err)
	}
	for _, network := range containers {
		if err := firewall.AdmitContainer(ctx, network); err != nil {
			t.Fatal(err)
		}
	}
	if err := firewall.SetMode(ctx, EnclaveEgressDirect); err != nil {
		t.Fatal(err)
	}
	installed, err := firewall.Installed()
	if err != nil || installed.Mode != EnclaveEgressDirect || len(installed.Containers) != 2 {
		t.Fatalf("installed %+v, %v", installed, err)
	}
	if err := firewall.WithdrawContainer(ctx, containers[0]); err != nil {
		t.Fatal(err)
	}
	installed, _ = firewall.Installed()
	if len(installed.Containers) != 1 || installed.Containers[0].HostInterface != containers[1].HostInterface {
		t.Errorf("after a withdrawal: %+v", installed.Containers)
	}
	want, err := EnclaveFirewallRuleset(installed, DefaultEnclaveFirewallSettings())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(system.scripts[len(system.scripts)-1], want) {
		t.Errorf("the last script is not the table installed")
	}
	// each script swaps the whole table in one transaction
	for _, script := range system.scripts {
		if !strings.HasPrefix(script, "table inet ur_enclave\ndelete table inet ur_enclave\ntable inet ur_enclave {") {
			t.Errorf("a script that does not swap the whole table: %q", script[:min(len(script), 80)])
		}
	}
	if enclaveFirewallBuildSystem == nil {
		unsupported := NewEnclaveHostFirewall(nil)
		if err := unsupported.Install(ctx, &EnclaveFirewallPlan{TunInterface: "ur-ur", Mode: EnclaveEgressNone}); !errors.Is(err, ErrEnclaveFirewallFailed) ||
			!errors.Is(err, ErrEnclaveFirewallUnsupported) {
			t.Errorf("an install with no system: %v", err)
		}
	}
}
