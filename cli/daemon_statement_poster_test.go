//go:build sidecar_e2e && sidecar_testhooks && !ios_extension && !sidecar_http && (darwin || linux)

package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A person's device on a network of its own, behind a daemon with every method of ur daemon's that these tests call.
// The daemon files its statements itself, and the network's log is read back: nothing stands in for its poster. It
// comes back once the daemon has made the person's vault, which it does with no call of theirs. confirm makes a call
// the person confirmed while the network's clock goes on: the storage may not have read the call's statement yet, and
// the daemon then asks it again, all within the 30 s that a call may take.
func newTestUrPosterDevice(t *testing.T) (device *testUrGitDevice, world *testUrFollowWorld, confirm func(method string, params any, reply any)) {
	t.Helper()
	world, engines, pairs := newDaemonHostedReaderWorld(t, 1, false)
	// an address is spelled under the network's label, which mail reads from the dns block's GET /dns/zone
	zone := &sidecar.DnsZone{NetworkId: world.networks[0].NetworkId(), Root: testUrLabelRoot, Label: "a7q2m9x4k1", Version: 1}
	engines.Api().ServeService("dns", http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.URL.Path != sidecar.DnsZonePath {
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(zone)
	}))
	t.Cleanup(func() { engines.Api().ServeService("dns", nil) })
	// a burner is counted against the plan's limits
	limits := map[string]int64{"mail_burners_active": 500, "mail_burner_creates_per_day": 50}
	world.net.Fakes().Quota.SetLimits(connect.Id(zone.NetworkId), &sidecar.QuotaLimits{Tier: "pro", Limits: limits})
	// the network's bridge brings the gate, at which what goes out waits for a yes
	world.bridges.follow(pairs[0].writer, pairs[0].writer.ConfigFollower())
	world.awaitFollowBuilt(world.networks[0])
	device = newTestUrGitDevice(t, world, pairs[0].writer, urEvsRepoMethods, urMailMethods, urIdMethods, urBurnerMethods)
	device.awaitVault()
	// right after a start ur says that mail has nothing to work on yet, and refuses to turn it on whoever asks
	world.member(engines, 5, 2*time.Minute).await("mail has started", func() (bool, string) {
		status := &urMailStatusReply{}
		err := device.client.Call(device.ctx, urMethodMailStatus, &urNetworkParams{}, false, status)
		return err == nil && status.NetworkKnown && !strings.Contains(status.Problem, "nothing to work on yet"), fmt.Sprintf("%+v, %v", status, err)
	})
	return device, world, func(method string, params any, reply any) {
		t.Helper()
		world.member(engines, 1, 30*time.Second).during(method, func() error {
			for {
				// a network's mail starts beside the daemon, which every ur command waits for
				if err := device.client.Call(device.ctx, method, params, true, reply); !isUrMailUnready(err) || device.ctx.Err() != nil {
					return err
				}
				runtime.Gosched()
			}
		})
	}
}

// Waits until the person's vault stands with one of their devices as its admin, the last the daemons file for it.
func (self *testUrGitDevice) awaitVault() {
	self.t.Helper()
	config := self.running.ConfigFollower().Client()
	for {
		end := config.Pin().GetVersion()
		vaults := self.reposOf(protocol.RepoKind_REPO_KIND_VAULT)
		if len(vaults) == 1 && 0 < len(self.running.ConfigFollower().VerifiedState().Repo(vaults[0]).GetAdmins()) {
			return
		}
		if _, err := config.WaitFor(self.ctx, end+1); err != nil {
			self.t.Fatalf("no vault was made: %v", err)
		}
	}
}

// The repos of kind that stand in the network's newest verified state.
func (self *testUrGitDevice) reposOf(kind protocol.RepoKind) []sidecar.Id {
	self.t.Helper()
	acl, err := self.running.ConfigFollower().VerifiedState().Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	found := []sidecar.Id{}
	for _, repoId := range acl.RepoIds() {
		if acl.Repo(repoId).GetKind() == kind {
			found = append(found, repoId)
		}
	}
	return found
}

// Where the network's log ends, once the device has read it all.
func (self *testUrGitDevice) logEnd() uint64 {
	self.t.Helper()
	config := self.running.ConfigFollower().Client()
	if err := config.CatchUp(self.ctx); err != nil {
		self.t.Fatal(err)
	}
	return config.Pin().GetVersion()
}

// Everything a person does from ur that files a statement for a repo, on a daemon as ur daemon wires it: a repository
// made, deleted and brought back, and mail turned on. A new address and a burner file none: they wait for a yes.
func TestDaemonFilesWhatAPersonAsksForARepository(t *testing.T) {
	device, world, confirm := newTestUrPosterDevice(t)
	made := device.create("Field notes")
	if made.Refusal != nil || made.Repository == nil {
		t.Fatalf("%+v", made)
	}
	repoId := made.Repository.RepoId
	params := &urEvsRepoParams{RepoId: repoId.String()}
	deletion := func() *protocol.AclRepo { return device.running.ConfigFollower().VerifiedState().Repo(repoId) }
	confirm(urMethodEvsDelete, params, &urEvsRepoReply{})
	if held := deletion().GetDeletion(); held.GetDeletedAt() == 0 || held.GetRestoredAt() != 0 {
		t.Fatalf("after the deletion: %+v", held)
	}
	confirm(urMethodEvsRestore, params, &urEvsRepoReply{})
	if held := deletion().GetDeletion(); held.GetRestoredAt() == 0 {
		t.Fatalf("after the restore: %+v", held)
	}

	for range 2 {
		// the second time finds what the first one made
		reply := &urMailEnableReply{}
		confirm(urMethodMailEnable, &urNetworkParams{}, reply)
		if reply.EnabledTimeMillis <= 0 {
			t.Errorf("mail is on since %d", reply.EnabledTimeMillis)
		}
		for _, kind := range []protocol.RepoKind{protocol.RepoKind_REPO_KIND_MAILCFG, protocol.RepoKind_REPO_KIND_MAILBOX} {
			if repos := device.reposOf(kind); len(repos) != 1 {
				t.Errorf("%d repos of kind %s", len(repos), kind)
			}
		}
	}
	api, err := world.net.Api()
	if err != nil {
		t.Fatal(err)
	}
	if count := api.RouteCount("POST /mail/enable"); count != 2 {
		t.Errorf("the api was told %d times", count)
	}

	end := device.logEnd()
	address := &urIdReply{}
	if err := device.client.Call(device.ctx, urMethodIdCreate, &urIdParams{Name: "hello"}, false, address); err != nil || address.Address != nil || address.ApprovalId == nil {
		t.Errorf("a new address: %+v, %v", address, err)
	}
	burner := &urBurnerReply{}
	if err := device.client.Call(device.ctx, urMethodBurnerCreate, &urBurnerParams{Site: "https://shop.example"}, false, burner); err != nil || burner.Address != "" || burner.ApprovalId == nil {
		t.Errorf("a new burner: %+v, %v", burner, err)
	}
	if now := device.logEnd(); now != end {
		t.Errorf("an address and a burner that wait for a yes moved the log from %d to %d", end, now)
	}
}

// An agent's program, whose calls come from a process of its harness, makes, deletes and restores no repository, turns
// no mail on and gets no address by itself, whether it says its call is confirmed or not. Nothing reaches the log.
func TestDaemonFilesNothingForAnAgentsProgram(t *testing.T) {
	device, world, confirm := newTestUrPosterDevice(t)
	kept, deleted := device.create("Field notes"), device.create("Old notes")
	if kept.Refusal != nil || deleted.Refusal != nil {
		t.Fatalf("%+v, %+v", kept.Refusal, deleted.Refusal)
	}
	confirm(urMethodEvsDelete, &urEvsRepoParams{RepoId: deleted.Repository.RepoId.String()}, &urEvsRepoReply{})

	// from here on this process is a harness of a run on this network, and what it calls is an agent's
	process, err := sidecar.SystemProcessTable().Process(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	runs, err := device.running.Runs()
	if err != nil {
		t.Fatal(err)
	}
	run := &sidecar.RunFile{RunId: sidecar.NewId(), Harness: "claude", ProcessId: process.Identity.Pid, ProcessStartMillis: process.Identity.StartMillis}
	if err := runs.Create(device.ctx, run); err != nil {
		t.Fatal(err)
	}
	end := device.logEnd()
	folder := t.TempDir()
	for _, call := range []struct {
		method string
		params any
	}{
		{sidecar.DaemonMethodGitRepositoriesCreate, &sidecar.DaemonGitRepositoriesCreateParams{Network: testUrGitNetworkLabel, Name: "An agent's"}},
		{urMethodEvsDelete, &urEvsRepoParams{RepoId: kept.Repository.RepoId.String()}},
		{urMethodEvsRestore, &urEvsRepoParams{RepoId: deleted.Repository.RepoId.String()}},
		{urMethodMailEnable, &urNetworkParams{}},
		{urMethodIdGroupCreate, &urIdParams{Name: "team"}},
		{urMethodIdRemove, &urIdParams{Name: "hello"}},
	} {
		for _, confirmed := range []bool{true, false} {
			if err := device.client.Call(device.ctx, call.method, call.params, confirmed, nil); err == nil {
				t.Errorf("%s, confirmed %t: an agent's call was done", call.method, confirmed)
			}
		}
	}
	// a folder an agent starts with ur git init becomes no repository
	reply := &sidecar.DaemonGitRunResult{}
	init := &sidecar.DaemonGitRunParams{Args: []string{"init", "ur://" + testUrGitNetworkLabel}, Dir: folder, Network: testUrGitNetworkLabel}
	if err := device.client.Call(device.ctx, sidecar.DaemonMethodGitRun, init, true, reply); err == nil && reply.ExitCode == 0 {
		t.Errorf("an agent's ur git init: %s%s", reply.Stdout, reply.Stderr)
	}
	// an address and a burner may be asked for, and wait for the person's yes
	for _, confirmed := range []bool{true, false} {
		address, burner := &urIdReply{}, &urBurnerReply{}
		if err := device.client.Call(device.ctx, urMethodIdCreate, &urIdParams{Name: "hello"}, confirmed, address); err == nil && address.Address != nil {
			t.Errorf("confirmed %t: an agent's address: %+v", confirmed, address.Address)
		}
		if err := device.client.Call(device.ctx, urMethodBurnerCreate, &urBurnerParams{Site: "https://shop.example"}, confirmed, burner); err == nil && burner.Address != "" {
			t.Errorf("confirmed %t: an agent's burner: %q", confirmed, burner.Address)
		}
	}

	if now := device.logEnd(); now != end {
		t.Errorf("an agent's calls moved the log from %d to %d", end, now)
	}
	if held := device.running.ConfigFollower().VerifiedState().Repo(kept.Repository.RepoId).GetDeletion(); held.GetDeletedAt() != 0 {
		t.Errorf("an agent deleted the repository: %+v", held)
	}
	if repos := device.reposOf(protocol.RepoKind_REPO_KIND_MAILBOX); len(repos) != 0 {
		t.Errorf("an agent turned mail on: %d mailboxes", len(repos))
	}
	api, err := world.net.Api()
	if err != nil {
		t.Fatal(err)
	}
	if count := api.RouteCount("POST /mail/enable"); count != 0 {
		t.Errorf("an agent told the api %d times that mail is on", count)
	}
	// the refusal says who may, in words an agent can pass on
	err = device.client.Call(device.ctx, urMethodEvsDelete, &urEvsRepoParams{RepoId: kept.Repository.RepoId.String()}, true, nil)
	if err == nil || !strings.Contains(err.Error(), sidecar.ErrDaemonMethodPersonOnly.Error()) {
		t.Errorf("the refusal: %v", err)
	}
}
