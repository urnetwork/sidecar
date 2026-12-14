package evsservice

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The two processes use the same Redis and clock. Each has its own account, identity and report.
func secondWalletWorker(t *testing.T, first *budgetFixture) *budgetFixture {
	t.Helper()
	client, err := newWriteBudgetClient(t.Context(), first.host.ServiceHost(), []string{"meta-1"}, first.settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	waits := make(chan struct{}, 8)
	client.waitHook = func() { waits <- struct{}{} }
	return &budgetFixture{
		t: t, ctx: t.Context(), waits: waits, clock: first.clock, host: first.host, settings: first.settings,
		client: client, account: client.clusterIdAccounts["meta-1"],
	}
}

func TestWriteBudgetWalletConservationAcrossPendingRecheck(t *testing.T) {
	for _, where := range []string{"same-process", "two-processes"} {
		for _, outcome := range []string{"allowed", "refused"} {
			t.Run(where+"/"+outcome, func(t *testing.T) {
				const wallet int64 = 100
				const cluster = "meta-1"
				const rank = sidecar.WriteP2RankDrop
				ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
				defer cancel()
				a := newBudgetFixture(t)
				a.governor = NewGovernor(cluster, a.settings, &GovernorState{WalletActivation: &GovernorWalletActivation{Epoch: "steady"},
					Seq: 1, TimeMs: a.clock.Now().UnixMilli(), BucketByteCount: 300000,
					WalletByteCount: wallet, Calibration: 1,
				})
				b := a
				workers := []*budgetFixture{a}
				if where == "two-processes" {
					b = secondWalletWorker(t, a)
					workers = append(workers, b)
				}

				tickWorkers := func() {
					t.Helper()
					for _, worker := range workers {
						worker.account.tick(ctx)
					}
				}
				step := func() *WriteBudgetAllowance {
					t.Helper()
					a.clock.Advance(a.settings.Interval)
					return a.publish(0)
				}
				acquire := func(worker *budgetFixture, work *sidecar.WriteP2Work) *pendingAdmission {
					t.Helper()
					admission := &pendingAdmission{done: make(chan struct{})}
					go func() {
						defer close(admission.done)
						admission.grant, admission.err = worker.client.AcquireP2(ctx, cluster, work)
					}()
					select {
					case <-worker.waits:
					case <-ctx.Done():
						t.Fatal("expected work to wait for the governor", ctx.Err())
					}
					return admission
				}
				wait := func(admission *pendingAdmission) {
					t.Helper()
					select {
					case <-admission.done:
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					}
				}

				entered, release := make(chan struct{}), make(chan struct{})
				refused := errors.New("work changed during recheck")
				a.client.DeclareP2Backlog(cluster, "first", rank, true, wallet)
				first := acquire(a, &sidecar.WriteP2Work{
					Rank: rank, Funded: true, ByteCount: wallet, Recheck: func(ctx context.Context) error {
						close(entered)
						select {
						case <-release:
							if outcome == "refused" {
								return refused
							}
							return nil
						case <-ctx.Done():
							return ctx.Err()
						}
					},
				})
				tickWorkers()
				firstWindow := step()
				if share := firstWindow.Shares[a.client.processId]; share == nil || share.FundedByteCount != wallet {
					t.Fatalf("first demand should get the saved %d-byte wallet at sequence %d: %+v", wallet, firstWindow.Seq, share)
				}
				// This demand arrives after publication, before either fresh process report. It races no
				// reports or fake timers, and will be seen while the first turn retains its reservation.
				b.client.DeclareP2Backlog(cluster, "second", rank, true, wallet)
				second := acquire(b, &sidecar.WriteP2Work{Rank: rank, Funded: true, ByteCount: wallet})
				tickWorkers()
				select {
				case <-entered:
				case <-ctx.Done():
					t.Fatal("first process failed to reach recheck", ctx.Err())
				}

				during := step()
				tickWorkers()
				if second.decided() || b.report().FundedDemandByteCounts[rank] == 0 {
					wait(second)
				}
				if first.decided() {
					t.Fatal("first recheck completed before release")
				}
				close(release)
				wait(first)
				if outcome == "refused" {
					if !errors.Is(first.err, refused) || first.grant != nil {
						t.Fatalf("refused result: grant %v, error %v", first.grant, first.err)
					}
				} else if first.err != nil || first.grant == nil {
					t.Fatalf("allowed result: grant %v, error %v", first.grant, first.err)
				} else {
					first.grant.Close()
				}

				// A correct implementation may have admitted the second work from A_U already, or it may
				// have waited until the first decision reconciles and either A2 or A_U can pay for it.
				for range 6 {
					if second.decided() || b.report().FundedDemandByteCounts[rank] == 0 {
						break
					}
					step()
					tickWorkers()
				}
				wait(second)
				if second.grant == nil || second.err != nil {
					t.Fatalf("second result: grant %v, error %v", second.grant, second.err)
				}
				second.grant.Close()
				// Allow a normal worker tick to report both completions and a fresh step to consume it.
				step()
				tickWorkers()
				last := step()
				var credit, funded, unfunded, flight int64
				for _, worker := range workers {
					report := worker.report()
					credit += report.CreditByteCount
					funded += report.FundedByteCount
					unfunded += report.UnfundedByteCount
					flight += report.InFlightByteCount
				}
				wantTotal := wallet
				if outcome == "allowed" {
					wantTotal += wallet
				}
				t.Logf("processes=%d initialW=%d credit=%d firstSeq=%d nextSeq=%d nextA2=%d nextAU=%d fundedIssued=%d unfundedIssued=%d finalW=%d inFlight=%d", len(workers), wallet, credit, firstWindow.Seq, during.Seq, during.FundedByteCount, during.UnfundedByteCount, funded, unfunded, last.WalletByteCount, flight)
				if funded > wallet+credit {
					t.Errorf("funded work issued %d bytes against %d bytes available across all processes", funded, wallet+credit)
				}
				if credit != 0 || flight != 0 || funded+unfunded != wantTotal || last.WalletByteCount != max(0, wallet+credit-funded) {
					t.Errorf("settlement: credit=%d inFlight=%d issued=%d want=%d finalW=%d", credit, flight, funded+unfunded, wantTotal, last.WalletByteCount)
				}
			})
		}
	}
}
