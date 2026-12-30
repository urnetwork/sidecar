// ur burner password against a fake daemon (burner_password_cmd.go; owner decision 1102): the value reaches the
// terminal alone, one login is asked for, a refusal shows its reason, and with no terminal nothing is asked.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A Burner target on one network, as the command learns its own enrollment from.
type testUrBurnerPasswordTarget struct {
	testUrMailAppTarget
}

func (self *testUrBurnerPasswordTarget) networkStatuses() []urNetworkStatus {
	return []urNetworkStatus{{NetworkId: sidecar.Id{0x11}, SidecarId: &sidecar.Id{0x12}, Generation: 7, State: "online"}}
}

func (self *testUrBurnerPasswordTarget) localListeners() []sidecar.DaemonLocalListenerStatus {
	return nil
}

// A daemon whose reveal answers reply, and the calls it took.
func startTestUrBurnerPasswordDaemon(t *testing.T, target urDaemonTarget, reply *sidecar.DaemonMailSecretReply) (*testUrDaemon, *[]*sidecar.DaemonMailSecretRevealParams) {
	t.Helper()
	asked := &[]*sidecar.DaemonMailSecretRevealParams{}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{
			Name: sidecar.DaemonMethodMailSecretReveal, Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonMailSecretRevealParams{}
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, err
				}
				*asked = append(*asked, params)
				own := *reply
				own.Value = append([]byte{}, reply.Value...)
				return &own, nil
			},
		}); err != nil {
			t.Fatal(err)
		}
	})
	return daemon, asked
}

// The password is written on the terminal and never on stdout, for the one login the name means, under this
// computer's own enrollment and member.
func TestUrBurnerPasswordShowsOnTheTerminalAlone(t *testing.T) {
	target := &testUrBurnerPasswordTarget{testUrMailAppTarget{client: newTestUrMailAppClient()}}
	daemon, asked := startTestUrBurnerPasswordDaemon(t, target, &sidecar.DaemonMailSecretReply{Value: []byte("a synthetic\x1b[2J password")})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "burner", "password", "shop.example"}); code != urExitFailed || len(*asked) != 0 {
		t.Fatalf("with no terminal: exit %d, %d asked", code, len(*asked))
	}
	stdout.Reset()
	stderr.Reset()
	tty := &testTty{}
	cli.openTty = func() (urTty, error) { return tty, nil }
	for _, name := range []string{"shop.example", "SHOP@otter-4821.acme.root.example", sidecar.Id{0x31}.String()} {
		if code := cli.main(t.Context(), []string{"ur", "burner", "password", name}); code != urExitOk {
			t.Fatalf("%s: exit %d: %q", name, code, stderr.String())
		}
	}
	if code := cli.main(t.Context(), []string{"ur", "burner", "password", "shop.example", "--notes"}); code != urExitOk {
		t.Fatalf("--notes: exit %d: %q", code, stderr.String())
	}
	shown := `a synthetic\u001b[2J password` + "\n"
	if tty.written.String() != strings.Repeat(shown, 4) || strings.Contains(stdout.String()+stderr.String(), "synthetic") {
		t.Errorf("the terminal %q, stdout %q, stderr %q", tty.written.String(), stdout.String(), stderr.String())
	}
	scope := sidecar.MemberReviewScope{Network: sidecar.Id{0x11}.String(), SidecarId: sidecar.Id{0x12}, Generation: 7, MemberId: sidecar.Id{0x41}}
	if len(*asked) != 4 || (*asked)[0].MemberReviewScope != scope || (*asked)[0].EntryId != (sidecar.Id{0x31}) ||
		(*asked)[0].Field != sidecar.MailSecretPassword || (*asked)[3].Field != sidecar.MailSecretNotes {
		t.Errorf("asked %+v", *asked)
	}
}

// A name of no login or of two asks nothing, and a refused unlock shows why and no value.
func TestUrBurnerPasswordAsksForOneLogin(t *testing.T) {
	client := newTestUrMailAppClient()
	client.entries = append(client.entries, &protocol.VaultEntry{
		EntryId: sidecar.Id{0x32}.Bytes(), Title: "Shop.example", Password: "another", State: protocol.VaultEntryState_VAULT_ENTRY_LIVE,
	})
	target := &testUrBurnerPasswordTarget{testUrMailAppTarget{client: client}}
	daemon, asked := startTestUrBurnerPasswordDaemon(t, target, &sidecar.DaemonMailSecretReply{Refused: sidecar.PersonUnlockOtherAsked})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "burner", "password", "bank.example"}); code != urExitFailed || len(*asked) != 0 {
		t.Errorf("a login the vault does not hold: exit %d, %d asked", code, len(*asked))
	}
	if code := cli.main(t.Context(), []string{"ur", "burner", "password", "shop.example"}); code != urExitFailed || len(*asked) != 0 ||
		!strings.Contains(stdout.String(), sidecar.Id{0x32}.String()) {
		t.Errorf("two logins of the name: exit %d, %d asked, %q", code, len(*asked), stdout.String())
	}
	stderr.Reset()
	if code := cli.main(t.Context(), []string{"ur", "burner", "password", sidecar.Id{0x31}.String(), "--code"}); code != urExitFailed ||
		!strings.Contains(stderr.String(), "another program asked") || tty.written.Len() != 0 {
		t.Errorf("a refused unlock: exit %d, %q, the terminal %q", code, stderr.String(), tty.written.String())
	}
}

// Each reason ur can refuse for has words for the person.
func TestUrUnlockReasonsHaveWords(t *testing.T) {
	for _, reason := range []sidecar.PersonUnlockReason{
		sidecar.PersonUnlockDeclined, sidecar.PersonUnlockTimedOut, sidecar.PersonUnlockOtherAsked, sidecar.PersonUnlockStillOpen,
		sidecar.PersonUnlockTooMany, sidecar.PersonUnlockEnded, sidecar.PersonUnlockChanged, sidecar.PersonUnlockNoDisplay, sidecar.PersonUnlockNoAgent,
		sidecar.PersonUnlockNotSetUp, sidecar.PersonUnlockNotInstalled, sidecar.PersonUnlockNeverAsks, sidecar.PersonUnlockUnsupported,
		sidecar.PersonUnlockFailed, sidecar.PersonUnlockKeysLost, sidecar.PersonUnlockNoKey, sidecar.PersonUnlockKeyLocked,
	} {
		if urUnlockReasonWords[reason] == "" {
			t.Errorf("%s has no words", reason)
		}
	}
	lost := &sidecar.Id{0x51}
	if words := urUnlockRefusalWords(&sidecar.DaemonMailSecretReply{Refused: sidecar.PersonUnlockKeysLost, LostNetworkId: lost}); !strings.Contains(words, "network "+lost.String()+" ") {
		t.Errorf("the lost network is not named: %s", words)
	}
}

// A computer in two networks, which finds one by its name or its id.
type testUrBurnerTwoNetworksTarget struct {
	testUrBurnerPasswordTarget
}

func (self *testUrBurnerTwoNetworksTarget) networkStatuses() []urNetworkStatus {
	return append(self.testUrBurnerPasswordTarget.networkStatuses(),
		urNetworkStatus{NetworkId: sidecar.Id{0x21}, Name: "plum-works", SidecarId: &sidecar.Id{0x22}, Generation: 3, State: "online"})
}

func (self *testUrBurnerTwoNetworksTarget) adminNetwork(hello *sidecar.DaemonHello, network string) (*urAdminNetworkReply, error) {
	switch network {
	case "plum-works", sidecar.Id{0x21}.String():
		return &urAdminNetworkReply{NetworkId: &sidecar.Id{0x21}, Name: "plum-works"}, nil
	case "":
		return nil, errors.New("this computer is in several networks: name one with --network")
	}
	return nil, errors.New("this computer is in no network of that name")
}

// Where a computer is in two networks, --network takes the one's name as well as its id, and without it nothing is asked.
func TestUrBurnerPasswordFindsTheNetworkByItsName(t *testing.T) {
	target := &testUrBurnerTwoNetworksTarget{testUrBurnerPasswordTarget{testUrMailAppTarget{client: newTestUrMailAppClient()}}}
	daemon, asked := startTestUrBurnerPasswordDaemon(t, target, &sidecar.DaemonMailSecretReply{Value: []byte("a synthetic password")})
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{}, nil }
	for _, name := range []string{"plum-works", sidecar.Id{0x21}.String()} {
		*asked = nil
		if code := cli.main(t.Context(), []string{"ur", "burner", "password", "shop.example", "--network=" + name}); code != urExitOk || len(*asked) != 1 ||
			(*asked)[0].Network != (sidecar.Id{0x21}).String() || (*asked)[0].Generation != 3 {
			t.Fatalf("%s: exit %d, asked %+v: %q", name, code, *asked, stderr)
		}
	}
	*asked = nil
	if code := cli.main(t.Context(), []string{"ur", "burner", "password", "shop.example"}); code != urExitFailed || len(*asked) != 0 {
		t.Fatalf("no network named: exit %d, %d asked", code, len(*asked))
	}
}
