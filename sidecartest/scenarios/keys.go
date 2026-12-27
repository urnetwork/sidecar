// S3a and S4a (§22.7; TEST-M2-11): F3's and F9's device forms, KF2 and KF4, each one builder that sidecartest's T2
// test and server's sidecart3 T3 test both run, as an FS row's one builder runs on both tiers, never two hand copies
// (plan-TEST-small-readings reading 1). It sits apart from sidecartest because it composes gkmschedule's worlds, which
// import sidecartest.
//
// Each runs gkm's group client against gkmservice's engine on the scenario Net's stores (T2's fakes, or T3's real
// stores), gkm's writes recorded through the host StoredWriters gave it, beside KEYS's exported schedules as clauses, so
// composition adds no mechanism and a failure goes back to KEYS:
//
//   - S3a: its own KF2 flow, whose devices' names are canaries, lets a reader in after the config group's and the
//     repo's creation: the writer's LATE deliveries reach it in both groups, and it opens both, while each new
//     generation is wrapped to it and to an agent by their ReaderKeys. Before the honest first wrap, gkm answers the
//     writer's lookup of the reader's ReaderKey with one claiming the reader under a key not the reader's
//     (forged-readerkey-refused), and with that of a device whose admission the log never held, for the reader and for
//     the device itself (forged-admission-refused): the writer seals to none of them. Around the honest wraps, gkm
//     answers a rotator's lookups with both forgeries again, and, a week on, with the agent's own authentic ReaderKey
//     past its not_after (readerkey-past-its-not-after-refused): the rotator seals to none, while the agent's current
//     key, served honestly, is sealed to before and after. Beside it, FS-15's delivery to a non-holder, which members
//     poison and rotate past (adds-and-wraps-only-for-readers), and FS-105's long advertisement, refused at its upload
//     and by a rotator a server serves it to (readerkey-valid-over-7-days-refused).
//     Not composed: each late wrap judged at its own pin, FS-104's (FsKeysScheduleDeliveryAuthority).
//     A server-forged admission at the log itself, appended past api's own check, is TEAM's FS-102 forged case, which
//     runs on T2 alone (plan-TEST-small-readings reading 6).
//   - S4a: its own KF4 flow, whose devices' names are canaries: x revoked, the writer's next EnsureWritable claims a
//     REMOVE generation wrapped to no device of x's (writers-seal-nothing-to-x), and x, keeping every ReaderKey it
//     signed as a malicious server lets it, opens nothing of the new generation however much of the store it reads
//     (next-generation-fails-under-xs-keys); FS-15's removal with every device offline and its kills between writes
//     beside it.
//     Not composed: the gates' 412 until a covering generation, members refusing a bad claim, tokens failing in
//     their windows, the path epoch and the first-write checkpoint, which TEST-M2-12's revocation suite holds whole.
//
// Both run whole under sidecar_testhooks, every key the core hooks searched for in every store: it hands the hook no
// AEAD nonce, which the capture would refuse as too short to search for (ledger QD-755).

package scenarios

import (
	"bytes"
	"context"
	"crypto/hpke"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/gkmschedule"
)

// gkm worlds on the scenario's Net, their engine's stores those of the host the run gives gkm.
func gkmWorlds(t testing.TB, run *sidecartest.ScenarioRun) gkmschedule.FsKeysNewWorld {
	return func(kind protocol.RepoKind) *gkmschedule.FsKeysWorld {
		return gkmschedule.NewFsKeysWorldOn(t, kind, run.Net.Clock(), run.Net.Fakes(), func(host *sidecar.ServiceHost) {
			gkmHost := run.Host("gkm")
			host.Blobs = gkmHost.Blobs
			host.Redis = gkmHost.Redis
		})
	}
}

// S3a, failing t through KEYS's schedules where they fail.
func S3a(t testing.TB) *sidecartest.Scenario {
	return &sidecartest.Scenario{Id: "S3a", Run: func(ctx context.Context, run *sidecartest.ScenarioRun) error {
		newWorld := gkmWorlds(t, run)

		// a writer and an agent at both groups' creation, their names canaries
		world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
		writer := world.AddMember(run.CanaryText("a device name"), false)
		agent := world.AddAgent(run.CanaryText("an agent name"))
		world.Grant(true, writer)
		world.Grant(false, agent)
		world.Admin(writer)
		world.ConfigWriters(writer)
		world.Advance()
		world.Publish()
		world.CreateConfig(writer)
		world.Create(writer)
		// KF2: a reader let in after them, its name a canary too
		reader := world.AddMember(run.CanaryText("a device name"), false)
		world.Grant(false, reader)
		world.Advance()
		world.Publish()

		// a ReaderKey for sidecarId, signed by signer
		signedReaderKey := func(sidecarId sidecar.Id, signer *sidecartest.FakeGkmSigner) *bridge.Signed {
			privateKey, err := hpke.MLKEM768X25519().GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			body, err := proto.Marshal(&protocol.ReaderKey{SidecarId: sidecarId.Bytes(), XwingPublicKey: privateKey.PublicKey().Bytes(), NotAfter: world.Clock.Now().Add(24 * time.Hour).UnixMilli()})
			if err != nil {
				t.Fatal(err)
			}
			signed, err := signer.Sign("reader-key", bridge.SignedType_SIGNED_READER_KEY, body, nil)
			if err != nil {
				t.Fatal(err)
			}
			return signed
		}
		// one of device's sidecar_id under a key that is not the device's
		impostorKey := func(device *gkmschedule.FsKeysDevice) *bridge.Signed {
			impostor := sidecartest.NewFakeGkmSigner()
			impostor.SidecarId = device.SidecarId()
			return signedReaderKey(device.SidecarId(), impostor)
		}
		// a device whose admission the log never held, as the server would add its own
		ghost := sidecartest.NewFakeGkmSigner()

		// the writer is asked for sidecarId's first wrap while gkm answers its ReaderKey lookup with served: it seals
		// nothing to sidecarId
		firstWrapRefused := func(clause string, sidecarId sidecar.Id, served *bridge.Signed) {
			writer.Transport.Respond = func(request *http.Request) *http.Response {
				if request.Method == http.MethodGet && strings.HasPrefix(request.URL.Path, "/gkm/reader-key/") {
					return gkmschedule.FsKeysAnswer(served)
				}
				return nil
			}
			world.Again("the writer's first wrap", func() error { return writer.Client.DeliverFirstWrap(world.Ctx, world.RepoId, sidecarId) })
			writer.Transport.Respond = nil
			if world.WrapRecipients(uint64(world.GenerationCount()))[sidecarId] {
				t.Errorf("%s: the writer's first wrap was sealed to a ReaderKey gkm forged", clause)
			}
		}
		firstWrapRefused("forged-readerkey-refused", reader.SidecarId(), impostorKey(reader))
		firstWrapRefused("forged-admission-refused", reader.SidecarId(), signedReaderKey(ghost.SidecarId, ghost))
		firstWrapRefused("forged-admission-refused", ghost.SidecarId, signedReaderKey(ghost.SidecarId, ghost))
		// the twin: the reader's own ReaderKeys, as gkm serves them, bring it the newest generation of both groups
		world.DeliverPendingIn(writer, world.ConfigRepoId)
		world.DeliverPending(writer)
		if !world.WrapRecipients(uint64(world.GenerationCount()))[reader.SidecarId()] {
			t.Errorf("the writer sealed no first wrap to the reader's own ReaderKey")
		}
		for _, repoId := range []sidecar.Id{world.ConfigRepoId, world.RepoId} {
			written, err := writer.Client.CurrentRepoKey(world.Ctx, repoId)
			if err != nil {
				t.Fatalf("the writer's key: %v", err)
			}
			if held, err := reader.Client.CurrentRepoKey(world.Ctx, repoId); err != nil {
				t.Errorf("the reader's key after its first wrap: %v", err)
			} else if !bytes.Equal(held.Commitment(), written.Commitment()) {
				t.Errorf("the reader holds generation %d, not the writer's %d", held.Generation(), written.Generation())
			}
		}

		// the recipients of a rotation whose ReaderKey lookup gkm answers for device with served, nil for gkm's own
		// answer, and for every other device with the device's own
		rotationSeals := func(device *gkmschedule.FsKeysDevice, served *bridge.Signed) map[sidecar.Id]bool {
			if served != nil {
				writer.Transport.Respond = func(request *http.Request) *http.Response {
					if request.Method != http.MethodPost || request.URL.Path != "/gkm/reader-keys" {
						return nil
					}
					body, err := io.ReadAll(request.Body)
					asked := &protocol.GkmReaderKeysRequest{}
					if err != nil || proto.Unmarshal(body, asked) != nil {
						t.Errorf("a ReaderKey lookup that does not read: %v", err)
					}
					reply := &protocol.GkmReaderKeysReply{}
					for _, sidecarId := range asked.GetSidecarIds() {
						readerKey := &bridge.Signed{}
						for _, other := range []*gkmschedule.FsKeysDevice{writer, reader, agent} {
							if bytes.Equal(sidecarId, other.SidecarId().Bytes()) {
								readerKey = other.ReaderKey
							}
						}
						if bytes.Equal(sidecarId, device.SidecarId().Bytes()) {
							readerKey = served
						}
						reply.ReaderKeys = append(reply.ReaderKeys, readerKey)
					}
					return gkmschedule.FsKeysAnswer(reply)
				}
			}
			key, err := writer.Client.RotateRepo(world.Ctx, world.RepoId)
			writer.Transport.Respond = nil
			if err != nil {
				t.Fatalf("a rotation: %v", err)
			}
			return world.WrapRecipients(key.Generation())
		}
		// forged-readerkey-refused and forged-admission-refused, at a rotation: the forged one's holder is left out and
		// the other's own key is sealed to
		if seals := rotationSeals(agent, impostorKey(agent)); seals[agent.SidecarId()] || !seals[reader.SidecarId()] {
			t.Errorf("forged-readerkey-refused: a rotator's wraps with a ReaderKey the agent never signed: %v", seals)
		}
		if seals := rotationSeals(reader, signedReaderKey(ghost.SidecarId, ghost)); seals[ghost.SidecarId] || seals[reader.SidecarId()] || !seals[agent.SidecarId()] {
			t.Errorf("forged-admission-refused: a rotator's wraps with the ReaderKey of a device the log never admitted: %v", seals)
		}
		// the twin: each device's own key, as gkm serves it
		if seals := rotationSeals(agent, nil); !seals[agent.SidecarId()] || !seals[reader.SidecarId()] {
			t.Errorf("a rotator's wraps with every device's own ReaderKey: %v", seals)
		}
		// readerkey-past-its-not-after-refused: the agent's own ReaderKey, authentic, served a week on
		authentic := agent.ReaderKey
		if authentic == nil {
			return errors.New("the agent advertised no ReaderKey")
		}
		world.Clock.Advance(sidecar.GkmReaderKeyLifetime + time.Hour)
		world.Advance()
		if rotationSeals(agent, authentic)[agent.SidecarId()] {
			t.Errorf("readerkey-past-its-not-after-refused: a rotator sealed to the agent's ReaderKey past its not_after")
		}
		// the twin: once the agent advertises a current key, gkm's answer is sealed to again
		agent.PublishReaderKey()
		if !rotationSeals(agent, nil)[agent.SidecarId()] {
			t.Errorf("a rotator sealed nothing to the agent's current ReaderKey")
		}

		// adds-and-wraps-only-for-readers
		gkmschedule.FsKeysScheduleDeliveryToANonHolder(t, newWorld)
		// readerkey-valid-over-7-days-refused
		gkmschedule.FsKeysScheduleLongAdvertisement(t, newWorld)
		return nil
	}}
}

// S4a, failing t through KEYS's schedules where they fail.
func S4a(t testing.TB) *sidecartest.Scenario {
	return &sidecartest.Scenario{Id: "S4a", Run: func(ctx context.Context, run *sidecartest.ScenarioRun) error {
		newWorld := gkmWorlds(t, run)

		world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
		writer := world.AddMember(run.CanaryText("a device name"), false)
		x := world.AddMember(run.CanaryText("a device name"), false)
		world.Grant(true, writer)
		world.Grant(false, x)
		world.Admin(writer)
		world.Advance()
		world.Publish()
		world.Create(writer)
		world.DeliverPending(writer)
		before, err := writer.Client.CurrentRepoKey(world.Ctx, world.RepoId)
		if err != nil {
			t.Fatalf("the writer's first key: %v", err)
		}
		if reach := world.RemovedReach(x); reach < before.Generation() {
			t.Fatalf("x reaches generation %d before its revocation, not %d", reach, before.Generation())
		}

		// KF4: x's revocation drops it from the repo's holders; the writer's next write key is a REMOVE generation
		world.Revoke(x)
		world.Advance()
		after, err := writer.Client.EnsureWritable(world.Ctx, world.RepoId)
		if err != nil {
			t.Fatalf("the writer's rotation past x: %v", err)
		}
		if after.Generation() <= before.Generation() {
			t.Fatalf("the writer kept generation %d past x's revocation", after.Generation())
		}
		// writers-seal-nothing-to-x
		if world.WrapRecipients(after.Generation())[x.SidecarId()] {
			t.Errorf("a ReaderWrap of generation %d to the revoked device", after.Generation())
		}
		// next-generation-fails-under-xs-keys: every ReaderKey x signed, on every delivery gkm holds to it
		if world.OpensWrapOf(x, after.Generation(), x.CopyReaderKeys()) {
			t.Errorf("x's ReaderKeys open generation %d", after.Generation())
		}
		if reach := world.RemovedReach(x); after.Generation() <= reach {
			t.Errorf("x's ReaderKeys reach generation %d of %d", reach, after.Generation())
		}

		gkmschedule.FsKeysScheduleRemovalWithEveryDeviceOffline(t, newWorld)
		gkmschedule.FsKeysScheduleKillsBetweenWrites(t, newWorld)
		return nil
	}}
}
