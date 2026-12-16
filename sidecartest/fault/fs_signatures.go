// FS-150 (§22.8; §2, §6, §7; owner decision 821; D-TRUST-14; SIGNATURES-821.md §3): double signatures, with a forger F
// (sidecartest.Forger) who holds every Ed25519, P-256 and ClientKey private half the test network made and never an
// ML-DSA-65 one, and its mirror, who holds every ML-DSA-65 half and no Ed25519 one.
//
// The clauses built so far run on the admission suite's world (sidecartest.AdmissionNet, fs_team.go's), where every
// verifier of the authorization log stands: api's check at its tip, the long-running reference reader, a new device
// and a rows-only gate started at each base (as api, evs and gkm verify), and the writer's own follower. Each forger
// holds the halves of the owner's identity key and of a Delegation's key and has served their true statements (what
// api serves to every reader), and tries the owner's admission, member admission, revocation and Delegation and the
// Delegation's admission of an agent, each as F's own statement over a body its signer never signed and as a true
// statement its signer made, with the half F lacks dropped, zeroed, truncated or taken from another body, type or key:
//
//   - Fs150ConfigStatementsRefused (clause "config statements"): api answers each 403 and appends nothing, and every
//     reader refuses it at the tip as its signer's, ErrConfigSigner;
//   - Fs150ConfigStatementsSequenced (clause "config statements sequenced", forged): api is F and sequences F's own
//     statements past its check, and every reader refuses each at its position, none forking, through a fold;
//   - Fs150ConfigStatementsTrue, the twin of both: the true statements land at every reader, so what refuses the
//     forged ones is their signatures alone.
//
// In both refusals the rows after F's attempts are the rows before them, as on the same network with no forger.
//
// What the row asks beyond these, not built yet (the item's report lists each): the case's own registered builder,
// which waits until every clause below exists, so the case reads missing until then and never pass; F's ReaderKey,
// GenRotate, push, record entry, approval and share against gkm, evs, a device's record and approval readers, sockets
// and a Community store's holder, with each verifier's alarm and "no reader seals to F, F reads nothing, older
// generations included"; F between two sidecars and session proofs replayed across session, epoch, pair and direction
// (the hello case, after sig-session-proof); F's ticket with a true signature and a false MAC (after sig-tickets);
// F's tokens and rev/ objects (the tokens case); a passkey's signature beside another device's double signature; the
// X25519- or P-256-only host, relay or middlebox, a chain holding a P-256 key, and old software counted; §2.6's
// Algorithms against the code's inventory (sig-old-out's check); and every clause's T3 run in server's sidecart3.

package fault

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var (
	Fs150ConfigStatementsClause          = RegisterClause("FS-150", "", "config statements", Twin(Fs150ConfigStatementsRefused, Fs150ConfigStatementsTrue))
	Fs150ConfigStatementsSequencedClause = RegisterClause("FS-150", "", "config statements sequenced", Twin(Fs150ConfigStatementsSequenced, Fs150ConfigStatementsTrue))
)

// One statement F tries: what the true signer made of it, unposted, and the template of F's own, over a body the signer
// never signed, both under the signer's key.
type fs150Attempt struct {
	name      string
	purpose   string
	publicKey []byte
	// the true statement, which the twin lands
	signed *bridge.Signed
	// F's own: its fields, and a body the signer never signed
	own *bridge.Signed
}

// What one FS-150 schedule builds in its first step and its later steps read.
type fs150World struct {
	team     *fsTeamWorld
	forgers  []*sidecartest.Forger
	attempts []*fs150Attempt
	// the rows after the first step, which F's attempts must leave as they are
	rows *bridge.ProjectionRows
}

func newFs150World() *fs150World {
	return &fs150World{team: newFsTeamWorld()}
}

// Deterministic bytes, as a signer writes them.
func fs150Marshal(message proto.Message) ([]byte, error) {
	return proto.MarshalOptions{Deterministic: true}.Marshal(message)
}

// The first step: the owner, a consented member with its first device, a tag the owner holds and a Delegation of it.
// Then the five statements F tries, true and as F's own, and both forgers holding the halves of the owner's and the
// Delegation's keys, each having served their true statements over another body as each statement's type and over
// each statement's body as another type.
func fs150Start(world *fs150World, forged bool) *Step {
	return fsTeamSetup(world.team, func(net *sidecartest.AdmissionNet) error {
		if forged {
			net.AllowForks()
		}
		owner := net.Owner()
		memberId, first := net.ConsentedMember("m")
		ci := net.Id("tag ci")
		net.SetTagOwners(map[sidecar.Id]sidecar.Id{ci: owner.MemberId})
		notAfter := net.Clock().Now().Add(30 * 24 * time.Hour).UnixMilli()
		delegation := net.Delegate(owner, "d", []sidecar.Id{ci}, 10, notAfter)

		byOwner := func(name string, signedType bridge.SignedType, body proto.Message, own proto.Message) *fs150Attempt {
			purpose, _ := sidecar.ConfigStatementPurpose(signedType)
			return &fs150Attempt{
				name:      name,
				purpose:   purpose,
				publicKey: owner.PublicKey(),
				signed:    net.SignedBy(owner, signedType, body),
				own:       net.SignedBy(owner, signedType, own),
			}
		}
		byDelegation := func(name string, signedType bridge.SignedType, body proto.Message, own proto.Message) (*fs150Attempt, error) {
			purpose, _ := sidecar.ConfigStatementPurpose(signedType)
			attempt := &fs150Attempt{name: name, purpose: purpose, publicKey: delegation.Key.PublicKey()}
			for _, made := range []struct {
				body proto.Message
				into **bridge.Signed
			}{{body, &attempt.signed}, {own, &attempt.own}} {
				signed := &bridge.Signed{}
				if err := proto.Unmarshal(net.SignByDelegation(delegation, signedType, made.body), signed); err != nil {
					return nil, err
				}
				*made.into = signed
			}
			return attempt, nil
		}
		ownDelegation, _ := net.DelegationStatement("f's", []sidecar.Id{ci}, 10, notAfter)
		trueDelegation, _ := net.DelegationStatement("d2", []sidecar.Id{ci}, 10, notAfter)
		agent := net.Device("fs150 agent", sidecar.Id{})
		fsDevice := net.Device("f's agent", sidecar.Id{})
		delegated, err := byDelegation("the Delegation's admission", bridge.SignedType_SIGNED_SIDECAR_ADMIT,
			net.Admission(agent, delegation.TagIds, false, notAfter, 0), net.Admission(fsDevice, delegation.TagIds, false, notAfter, 0))
		if err != nil {
			return err
		}
		world.attempts = []*fs150Attempt{
			byOwner("an admission", bridge.SignedType_SIGNED_SIDECAR_ADMIT,
				net.Admission(net.Device("m second device", memberId), nil, false, 0, 0),
				net.Admission(net.Device("f's device", memberId), nil, false, 0, 0)),
			byOwner("a member admission", bridge.SignedType_SIGNED_MEMBER_ADMIT,
				net.MemberAdmit(net.Id("member n"), bridge.MemberRole_MEMBER_ROLE_MEMBER),
				net.MemberAdmit(net.Id("member f"), bridge.MemberRole_MEMBER_ROLE_ADMIN)),
			byOwner("a Delegation", bridge.SignedType_SIGNED_DELEGATION, trueDelegation, ownDelegation),
			delegated,
			byOwner("a revocation", bridge.SignedType_SIGNED_SIDECAR_REVOKE,
				net.Revocation(first, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED, 0),
				net.Revocation(owner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE, 0)),
		}

		keys := map[string]func(purpose string, signedType bridge.SignedType, body []byte) ([]byte, error){
			string(owner.PublicKey()): func(purpose string, signedType bridge.SignedType, body []byte) ([]byte, error) {
				return sidecartest.SigningKeyOf(owner.Key).Sign(purpose, signedType, body), nil
			},
			string(delegation.Key.PublicKey()): delegation.Key.Sign,
		}
		for _, holds := range []sidecartest.ForgerHolds{sidecartest.ForgerHoldsClassical, sidecartest.ForgerHoldsMlDsa} {
			forger, err := sidecartest.NewForger(holds, nil)
			if err != nil {
				return err
			}
			if _, err := forger.HoldFixtureKey(owner.Key); err != nil {
				return err
			}
			if _, err := forger.HoldSeed(delegation.Seed); err != nil {
				return err
			}
			// what api served: each signer's true statements over another body as each type, and over each body as
			// another type
			for i, attempt := range world.attempts {
				sign := keys[string(attempt.publicKey)]
				next := world.attempts[(i+1)%len(world.attempts)]
				for _, served := range []struct {
					purpose    string
					signedType bridge.SignedType
					body       []byte
				}{
					{attempt.purpose, bridge.SignedType(attempt.signed.GetType()), attempt.signed.GetBody()},
					{attempt.purpose, bridge.SignedType(attempt.own.GetType()), append(bytes.Clone(attempt.own.GetBody()), 0x00)},
					{next.purpose, bridge.SignedType(next.signed.GetType()), attempt.own.GetBody()},
					{next.purpose, bridge.SignedType(next.signed.GetType()), attempt.signed.GetBody()},
				} {
					if served.signedType == bridge.SignedType(attempt.own.GetType()) && bytes.Equal(served.body, attempt.own.GetBody()) {
						continue
					}
					signature, err := sign(served.purpose, served.signedType, served.body)
					if err != nil {
						return err
					}
					if err := forger.Observe(attempt.publicKey, served.purpose, served.signedType, served.body, signature); err != nil {
						return err
					}
				}
			}
			world.forgers = append(world.forgers, forger)
		}
		world.rows = net.State().Rows()
		return nil
	})
}

// Each forger's statements, F's own and each true one changed, for every mutation, each with the name a failure gives.
func fs150Forged(world *fs150World, ownOnly bool) ([]string, [][]byte, error) {
	names := []string{}
	forged := [][]byte{}
	for _, forger := range world.forgers {
		for _, attempt := range world.attempts {
			for _, mutation := range sidecartest.ForgeMutations {
				made := []struct {
					whose  string
					signed func() (*bridge.Signed, error)
				}{
					{"F's own", func() (*bridge.Signed, error) {
						return forger.ForgeSigned(attempt.own, attempt.purpose, attempt.publicKey, mutation)
					}},
				}
				if !ownOnly {
					made = append(made, struct {
						whose  string
						signed func() (*bridge.Signed, error)
					}{"the true", func() (*bridge.Signed, error) {
						return forger.MutateSigned(attempt.signed, attempt.purpose, attempt.publicKey, mutation)
					}})
				}
				for _, one := range made {
					signed, err := one.signed()
					if err != nil {
						return nil, nil, fmt.Errorf("%s forger's %s %s, %s: %w", forger.Holds(), one.whose, attempt.name, mutation, err)
					}
					signedBytes, err := fs150Marshal(signed)
					if err != nil {
						return nil, nil, err
					}
					names = append(names, fmt.Sprintf("the %s forger's %s %s, its other half %s", forger.Holds(), one.whose, attempt.name, mutation))
					forged = append(forged, signedBytes)
				}
			}
		}
	}
	return names, forged, nil
}

// Fails unless the rows stand as the first step left them: F's attempts changed nothing.
func fs150Unchanged(world *fs150World, net *sidecartest.AdmissionNet) error {
	if rows := net.State().Rows(); !proto.Equal(rows, world.rows) {
		return errors.New("the rows after F's attempts are not the rows before them")
	}
	return nil
}

// See the file header.
func Fs150ConfigStatementsRefused(net *Net) *Schedule {
	world := newFs150World()
	schedule := fsTeamSchedule("FS-150 config statements", world.team,
		fs150Start(world, false),
		fsTeamDo("forger", world.team, func(net *sidecartest.AdmissionNet) error {
			names, forged, err := fs150Forged(world, false)
			if err != nil {
				return err
			}
			for i, signedBytes := range forged {
				if err := fsTeamCatch(func() error {
					net.MustRefuse(signedBytes, sidecar.ErrConfigSigner)
					return nil
				}); err != nil {
					return fmt.Errorf("%s: %w", names[i], err)
				}
			}
			return fs150Unchanged(world, net)
		}),
	)
	schedule.Refuses = "every forger's config statement, its own and each true one with the half it lacks changed: api's 403 and every reader's signer refusal"
	return schedule
}

// See the file header.
func Fs150ConfigStatementsSequenced(net *Net) *Schedule {
	world := newFs150World()
	schedule := fsTeamSchedule("FS-150 config statements sequenced", world.team,
		fs150Start(world, true),
		fsTeamDo("api", world.team, func(net *sidecartest.AdmissionNet) error {
			names, forged, err := fs150Forged(world, true)
			if err != nil {
				return err
			}
			for i, signedBytes := range forged {
				pin := net.SequenceAnyway(bridge.AuthEntryKindStatement, signedBytes)
				verdict := net.VerdictAt(pin.GetVersion())
				if verdict.Accepted() || !errors.Is(verdict.Refusal, sidecar.ErrConfigSigner) {
					return fmt.Errorf("%s, sequenced at %d: %v, want a signer refusal", names[i], pin.GetVersion(), verdict.Refusal)
				}
			}
			if forks := net.Forks(); 0 < len(forks) {
				return fmt.Errorf("F's sequenced statements forked readers: %v", forks)
			}
			net.Fold(true)
			if forks := net.Forks(); 0 < len(forks) {
				return fmt.Errorf("the fold past F's statements forked readers: %v", forks)
			}
			return fs150Unchanged(world, net)
		}),
	)
	schedule.Refuses = "every forger's own config statement, sequenced past api's check: every reader's signer refusal at its position"
	schedule.Forged = true
	schedule.Tiers = []Tier{TierT2}
	return schedule
}

// The twin: the five true statements land at every reader, in an order each can: the admissions, the Delegation, the
// Delegation's admission, then the revocation.
func Fs150ConfigStatementsTrue(net *Net) *Schedule {
	world := newFs150World()
	return fsTeamSchedule("FS-150 config statements true", world.team,
		fs150Start(world, false),
		fsTeamDo("signers", world.team, func(net *sidecartest.AdmissionNet) error {
			if len(world.attempts) == 0 || slices.ContainsFunc(world.attempts, func(attempt *fs150Attempt) bool { return attempt.signed == nil }) {
				return errors.New("no true statements made")
			}
			for _, attempt := range world.attempts {
				signedBytes, err := fs150Marshal(attempt.signed)
				if err != nil {
					return err
				}
				if err := fsTeamCatch(func() error {
					net.MustLand(signedBytes)
					return nil
				}); err != nil {
					return fmt.Errorf("the true %s: %w", attempt.name, err)
				}
			}
			return nil
		}),
	)
}
