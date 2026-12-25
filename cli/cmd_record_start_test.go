// The commands that read the record, in the first moments of the daemon one of them started.

package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Each command that names a log of the record, or reads one, waits until the daemon it may itself have started has read
// the network's log: before that no log has a name, and the answer was that this author has no vault.
func TestUrRecordCommandsWaitForTheLogToStand(t *testing.T) {
	// a new team record gets no further than its client, so none is filed here
	build := urDaemonEvsClient
	t.Cleanup(func() { urDaemonEvsClient = build })
	urDaemonEvsClient = func(running *sidecar.Sidecar) (*sidecar.EvsClient, error) { return nil, errUrNoEvsClient }
	world := newTestUrFollowWorldWithSettings(t, 1, func() *sidecar.SidecarSettings {
		return testUrHostedDaemonSettings(sidecar.DefaultSidecarSettings())
	})
	network := world.networks[0]
	owner, vaultId := network.Owner(), sidecar.NewId()
	network.MustLand(network.Sign(owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: network.Header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	}))
	// the device's reads of the log are held until each command has been asked
	held := make(chan struct{})
	api, err := world.net.Api()
	if err != nil {
		t.Fatal(err)
	}
	api.SetRouteGate(func(method string, path string) bool {
		if strings.HasPrefix(path, "/network/config/") {
			select {
			case <-held:
			case <-world.ctx.Done():
			}
		}
		return true
	})
	running := world.host(network, nil)
	target := &urDaemonNetwork{daemon: world.daemon(running).daemon}

	type answer struct {
		name  string
		logId sidecar.Id
		err   error
	}
	// Whatever a command answers whose run or store this world lacks, it answers once the log stands, never before.
	standing := func(command func(ctx context.Context) error) func(ctx context.Context) (sidecar.Id, error) {
		return func(ctx context.Context) (sidecar.Id, error) {
			err := command(ctx)
			if running.ConfigFollower().Client() == nil {
				return sidecar.Id{}, fmt.Errorf("answered before the log stood: %v", err)
			}
			return vaultId, nil
		}
	}
	commands := map[string]func(ctx context.Context) (sidecar.Id, error){
		"attest": standing(func(ctx context.Context) error {
			_, err := target.recordAttest(ctx, &urRecordAttestParams{
				Statement: sidecar.RecordStatementReviewed.String(), Commits: []string{strings.Repeat("1", 40)},
			}, os.Getpid(), true)
			return err
		}),
		"admin record new": standing(func(ctx context.Context) error {
			_, err := target.fileNewTeamRecord(ctx, "")
			return err
		}),
		"harness show": standing(func(ctx context.Context) error {
			// a call that names its network waits for the log of that one
			_, err := target.harnessShow(ctx, &urHarnessShowParams{Run: sidecar.NewId().String(), Network: running.Identity().NetworkId.String()})
			return err
		}),
		"harness continue": standing(func(ctx context.Context) error {
			_, err := target.harnessContinuePlan(ctx, &sidecar.HarnessContinueParams{})
			return err
		}),
		"harness runs": standing(func(ctx context.Context) error {
			_, err := target.harnessRuns(ctx, &sidecar.HarnessRunsParams{})
			return err
		}),
		"harness runs --expire": standing(func(ctx context.Context) error {
			_, err := target.harnessRunsExpire(ctx, &sidecar.HarnessRunsExpireParams{}, os.Getpid(), true)
			return err
		}),
		"export": func(ctx context.Context) (sidecar.Id, error) {
			_, args, err := target.recordExportArgs(ctx, &urRecordExportParams{Log: sidecar.RecordLogNameVault, Format: "jsonl"}, 0, false, false)
			if err != nil {
				return sidecar.Id{}, err
			}
			return args.LogId, nil
		},
		"log": func(ctx context.Context) (sidecar.Id, error) {
			_, logId, err := target.recordLog(ctx, "", sidecar.RecordLogNameVault)
			return logId, err
		},
		"disclose": func(ctx context.Context) (sidecar.Id, error) {
			_, args, err := target.recordDiscloseArgs(ctx, &urRecordDiscloseParams{Log: sidecar.RecordLogNameVault}, 0)
			if err != nil {
				return sidecar.Id{}, err
			}
			return args.LogId, nil
		},
		"harness export": func(ctx context.Context) (sidecar.Id, error) {
			_, record, err := target.standingRecordOf(ctx, "")
			if err != nil {
				return sidecar.Id{}, err
			}
			return record.SessionReader().VaultId()
		},
	}
	asked, answers := make(chan struct{}, len(commands)), make(chan answer, len(commands))
	for name, command := range commands {
		go func() {
			asked <- struct{}{}
			logId, err := command(world.ctx)
			answers <- answer{name: name, logId: logId, err: err}
		}()
	}
	for range commands {
		<-asked
	}
	if client := running.ConfigFollower().Client(); client != nil {
		t.Fatal("the device stood on a log it was not given")
	}
	close(held)
	for range commands {
		if got := <-answers; got.err != nil || got.logId != vaultId {
			t.Errorf("%s as the daemon starts names the vault %s, %v, want %s", got.name, got.logId, got.err, vaultId)
		}
	}
}
