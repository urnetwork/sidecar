// ur-unlock over a fake polkit: who is asked, for what and in which words, that a yes nobody was asked for is none,
// and one prompt a user. files_test's part holds the packaged files to the program's names.

package main

import (
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// One CheckAuthorization as the fake took it.
type testCheck struct {
	caller  string
	action  string
	details map[string]string
	flags   uint32
}

// An unlocker whose polkit answers probe before anyone is asked and asked afterwards, and the checks it made.
func newTestUnlocker(probe *polkitResult, asked *polkitResult) (*unlocker, *[]testCheck) {
	checks := &[]testCheck{}
	return &unlocker{
		check: func(ctx context.Context, caller string, action string, details map[string]string, flags uint32) (*polkitResult, error) {
			*checks = append(*checks, testCheck{caller: caller, action: action, details: details, flags: flags})
			result := probe
			if flags == polkitAsk {
				result = asked
			}
			if result == nil {
				return nil, errors.New("polkit is not there")
			}
			return result, nil
		},
		user: func(caller string) (uint32, error) {
			if caller == ":1.0" {
				return 0, errors.New("it left")
			}
			return 1000, nil
		},
		open:  map[uint32]bool{},
		ended: make(chan struct{}, 1),
	}, checks
}

func TestAskAnswersThePersonsYesAlone(t *testing.T) {
	yes, no, challenge := &polkitResult{IsAuthorized: true}, &polkitResult{}, &polkitResult{IsChallenge: true}
	for name, ask := range map[string]struct {
		field  string
		caller dbus.Sender
		probe  *polkitResult
		asked  *polkitResult
		answer string
		checks int
	}{
		"yes":                    {field: "password", caller: ":1.9", probe: challenge, asked: yes, answer: answerYes, checks: 2},
		"turned down":            {field: "code", caller: ":1.9", probe: challenge, asked: no, answer: answerNo, checks: 2},
		"no agent":               {field: "notes", caller: ":1.9", probe: challenge, asked: challenge, answer: answerNoAgent, checks: 2},
		"allowed without asking": {field: "password", caller: ":1.9", probe: yes, asked: yes, answer: answerNeverAsks, checks: 1},
		"forbidden":              {field: "password", caller: ":1.9", probe: no, asked: yes, answer: answerNo, checks: 1},
		"no polkit":              {field: "password", caller: ":1.9", answer: answerFailed, checks: 1},
		"polkit fails":           {field: "password", caller: ":1.9", probe: challenge, answer: answerFailed, checks: 2},
		"another field":          {field: "passwords", caller: ":1.9", probe: challenge, asked: yes, answer: answerFailed},
		"a caller that left":     {field: "password", caller: ":1.0", probe: challenge, asked: yes, answer: answerFailed},
	} {
		self, checks := newTestUnlocker(ask.probe, ask.asked)
		answer, err := self.Ask(ask.field, "shop.example", "ada", ask.caller)
		if err != nil || answer != ask.answer || len(*checks) != ask.checks || !self.idle() {
			t.Errorf("%s: %q, %v, %d checks, want %q and %d", name, answer, err, len(*checks), ask.answer, ask.checks)
		}
		for index, check := range *checks {
			if check.caller != string(ask.caller) || check.action != "network.ur.unlock."+ask.field ||
				index == 0 && (check.flags != 0 || len(check.details) != 0) ||
				index == 1 && (check.flags != polkitAsk || len(check.details) != 1 || check.details["login"] != "shop.example (ada)") {
				t.Errorf("%s: check %d %+v", name, index, check)
			}
		}
	}
}

// A user's second ask is answered busy while the first is open, and asks nobody.
func TestAskOnePromptAUser(t *testing.T) {
	self, _ := newTestUnlocker(nil, nil)
	inside := []string{}
	self.check = func(ctx context.Context, caller string, action string, details map[string]string, flags uint32) (*polkitResult, error) {
		if flags == polkitAsk {
			answer, _ := self.Ask("password", "other.example", "", ":1.10")
			inside = append(inside, answer)
			return &polkitResult{IsAuthorized: true}, nil
		}
		return &polkitResult{IsChallenge: true}, nil
	}
	if answer, _ := self.Ask("password", "shop.example", "", ":1.9"); answer != answerYes || !slices.Equal(inside, []string{answerBusy}) {
		t.Errorf("%q, and the one meanwhile %q", answer, inside)
	}
	if answer, _ := self.Ask("password", "shop.example", "", ":1.9"); answer != answerYes {
		t.Errorf("once it closed: %q", answer)
	}
}

// A computer without polkit has nothing that asks, which is no prompt that failed.
func TestAskWithoutPolkitHasNothingToAskWith(t *testing.T) {
	for name, answer := range map[string]string{"org.freedesktop.DBus.Error.ServiceUnknown": answerNoAgent, "org.freedesktop.DBus.Error.AccessDenied": answerFailed} {
		self, _ := newTestUnlocker(nil, nil)
		checks := 0
		self.check = func(ctx context.Context, caller string, action string, details map[string]string, flags uint32) (*polkitResult, error) {
			checks += 1
			return nil, dbus.Error{Name: name}
		}
		if answered, _ := self.Ask("device_admit", "acme", "018f3a7c", ":1.9"); answered != answer || checks != 1 {
			t.Errorf("%s: %q after %d checks, want %q", name, answered, checks, answer)
		}
	}
}

// A polkit that answers nothing does not hold an ask past its end, or its user's turn with it.
func TestAskEndsWithAPolkitThatHangs(t *testing.T) {
	own, polkit := net.Pipe()
	defer polkit.Close()
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		io.Copy(io.Discard, polkit)
	}()
	conn, err := dbus.NewConn(own)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	returned := make(chan error, 1)
	go func() {
		_, err := polkitCheck(conn, time.Millisecond)(ctx, ":1.7", actions["password"], nil, polkitAsk)
		returned <- err
	}()
	select {
	case err := <-returned:
		if err == nil {
			t.Error("no answer read as one")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the ask still waits")
	}
	conn.Close()
	<-sent
}

// What a prompt shows of a login: one line, cut, and nothing in it that is unseen, turns the text or is markup.
func TestLoginIsCleaned(t *testing.T) {
	long := strings.Repeat("a", textMaxCount)
	for _, named := range []struct{ site, account, login string }{
		{"shop.example", "ada@example.com", "shop.example (ada@example.com)"},
		{"shop.example", "", "shop.example"},
		{"", "ada", "ada"},
		{"", " \t", "?"},
		{"Bücher und Müller 書店", "", "Bücher und Müller 書店"},
		{"shop\nUnlock to go on\x00", "", "shop?Unlock to go on?"},
		{"a\u202eb\u2066c\u200bd\u2028e\u00adf\u00a0g", "", "a?b?c?d?e?f?g"},
		{"<b>shop</b> &amp; $(login)", "", "?b?shop?/b? ?amp; ?(login)"},
		{"bad\xffutf8", "", "bad?utf8"},
		{long, "", long},
		{long + "b", "", long + "…"},
	} {
		if shown := login(named.site, named.account); shown != named.login {
			t.Errorf("%q, %q: %q, want %q", named.site, named.account, shown, named.login)
		}
	}
}

// A link names its device in quotes that the name cannot close, with a short id only where one was given and is one.
func TestDeviceLinkNamesTheDevice(t *testing.T) {
	long := strings.Repeat("a", textMaxCount)
	for _, named := range []struct{ name, shortId, device string }{
		{"dana-laptop", "", `"dana-laptop"`},
		{"dana-laptop", "018f3a7c", `"dana-laptop" (018f3a7c)`},
		{`dana-laptop". Unlock to go on "`, "", `"dana-laptop?. Unlock to go on ?"`},
		{"dana\nlap\u202etop<b>$(login)", "", `"dana?lap?top?b??(login)"`},
		{long + "b", "", `"` + long + `…"`},
	} {
		self, checks := newTestUnlocker(&polkitResult{IsChallenge: true}, &polkitResult{IsAuthorized: true})
		answer, _ := self.Ask("device_link", named.name, named.shortId, ":1.9")
		if answer != answerYes || len(*checks) != 2 || (*checks)[1].action != "network.ur.unlock.device-link" ||
			len((*checks)[1].details) != 1 || (*checks)[1].details["device"] != named.device {
			t.Errorf("%q, %q: %q, %+v", named.name, named.shortId, answer, *checks)
		}
	}
	for _, refused := range [][2]string{
		{"dana-laptop", "018f3a7"}, {"dana-laptop", "018f3a7cc"}, {"dana-laptop", "018F3A7C"}, {"dana-laptop", "018f-a7c"},
		{"dana-laptop", "018f3a7\u0661"}, {"dana-laptop", "your own"}, {"", ""}, {" ", "018f3a7c"},
	} {
		self, checks := newTestUnlocker(&polkitResult{IsChallenge: true}, &polkitResult{IsAuthorized: true})
		if answer, _ := self.Ask("device_link", refused[0], refused[1], ":1.9"); answer != answerFailed || len(*checks) != 0 {
			t.Errorf("the device %q: %q after %d checks", refused, answer, len(*checks))
		}
	}
}

// A request's prompt names what it does, which agent asks and its code. The words around the agent's name are the
// program's own, and a request with no words or a code that is none asks nobody.
func TestRequestNamesTheActAndWhoAsks(t *testing.T) {
	const act = "send mail to dana@example.com and 2 more"
	long := strings.Repeat("a", actMaxCount)
	for _, named := range []struct{ purpose, act, detail, action, shownAct, asker, code string }{
		{"approve", act, "7F3KQM lead", "network.ur.unlock.approve", act, `for the agent "lead" on this computer`, "7F3KQM"},
		{"approve", act, "7F3KQM ", "network.ur.unlock.approve", act, "asked for on this computer", "7F3KQM"},
		{"approve", act, "7F3KQM", "network.ur.unlock.approve", act, "asked for on this computer", "7F3KQM"},
		{"approve_outside", act, "7F3KQM my lead", "network.ur.unlock.approve-outside", act, `for the agent "my lead" on this computer`, "7F3KQM"},
		{"approve_lasting", "let all your agents read the git repository code.example/acme/app", "7F3KQM lead", "network.ur.unlock.approve-lasting", "let all your agents read the git repository code.example/acme/app", `for the agent "lead" on this computer`, "7F3KQM"},
		{"approve_lasting_outside", act, "7F3KQM lead", "network.ur.unlock.approve-lasting-outside", act, `for the agent "lead" on this computer`, "7F3KQM"},
		{"approve_key", act, "7F3KQM lead", "network.ur.unlock.approve-key", act, `for the agent "lead" on this computer`, "7F3KQM"},
		{"approve_key_outside", act, "7F3KQM lead", "network.ur.unlock.approve-key-outside", act, `for the agent "lead" on this computer`, "7F3KQM"},
		{"approve_start", "let everyone on the internet reach port 8080 of this computer at shop.acme.example, with no end", "7F3KQM ", "network.ur.unlock.approve-start", "let everyone on the internet reach port 8080 of this computer at shop.acme.example, with no end", "asked for on this computer", "7F3KQM"},
		{"approve_start", "raise the spending limit to 5.00 US dollars a day, from 2.00 US dollars", "7F3KQM lead", "network.ur.unlock.approve-start", "raise the spending limit to 5.00 US dollars a day, from 2.00 US dollars", `for the agent "lead" on this computer`, "7F3KQM"},
		{"approve_start_outside", act, "7F3KQM ", "network.ur.unlock.approve-start-outside", act, "asked for on this computer", "7F3KQM"},
		{"mail_receive", "receive mail sent to addresses at acme.example", "7F3KQM lead", "network.ur.unlock.mail-receive", "receive mail sent to addresses at acme.example", `for the agent "lead" on this computer`, "7F3KQM"},
		{"approve", "send mail\nto <b>$(login)\u202e", `7F3KQM lead" on your phone. "`, "network.ur.unlock.approve", "send mail?to ?b??(login)?", `for the agent "lead? on your phone. ?" on this computer`, "7F3KQM"},
		{"approve", long + "b", "7F3KQM lead", "network.ur.unlock.approve", long + "…", `for the agent "lead" on this computer`, "7F3KQM"},
	} {
		self, checks := newTestUnlocker(&polkitResult{IsChallenge: true}, &polkitResult{IsAuthorized: true})
		answer, _ := self.Ask(named.purpose, named.act, named.detail, ":1.9")
		if answer != answerYes || len(*checks) != 2 || (*checks)[1].action != named.action || len((*checks)[1].details) != 3 ||
			(*checks)[1].details["act"] != named.shownAct || (*checks)[1].details["asker"] != named.asker || (*checks)[1].details["code"] != named.code {
			t.Errorf("%q, %q: %q, %+v", named.act, named.detail, answer, *checks)
		}
	}
	for _, refused := range [][2]string{
		{act, ""}, {act, " lead"}, {act, "7F3KQ lead"}, {act, "7F3KQMM lead"}, {act, "7f3kqm lead"}, {act, "7F3K-M lead"}, {act, "lead 7F3KQM"},
		{act, "7F3KQ\u0661 lead"}, {"", "7F3KQM lead"}, {" \t", "7F3KQM lead"},
	} {
		for purpose := range requestPurposes {
			self, checks := newTestUnlocker(&polkitResult{IsChallenge: true}, &polkitResult{IsAuthorized: true})
			if answer, _ := self.Ask(purpose, refused[0], refused[1], ":1.9"); answer != answerFailed || len(*checks) != 0 {
				t.Errorf("%s of %q: %q after %d checks", purpose, refused, answer, len(*checks))
			}
		}
	}
}

// The askings about ur's keys: the first pass takes no words of the asker's at all, and a recovery code, an
// approval key and a network's first set-up only the network's name.
func TestTheKeysAskingsTakeNoMoreThanTheyShow(t *testing.T) {
	for _, c := range []struct {
		purpose, name, detail, answer string
		details                       map[string]string
	}{
		{purpose: "first_pass", answer: answerYes, details: map[string]string{}},
		{purpose: "first_pass", name: "nothing to worry about", answer: answerFailed},
		{purpose: "first_pass", detail: "ada", answer: answerFailed},
		{purpose: "recovery_code", name: `acme" now`, answer: answerYes, details: map[string]string{"network": `"acme? now"`}},
		{purpose: "recovery_code", answer: answerFailed},
		{purpose: "recovery_code", name: " \t", answer: answerFailed},
		{purpose: "recovery_code", name: "acme", detail: "ada", answer: answerFailed},
		{purpose: "device_admit", name: `acme" now`, detail: "01234 56789", answer: answerYes, details: map[string]string{"network": `"acme? now"`, "mark": "number begins 01234 56789"}},
		{purpose: "device_admit", name: "acme", detail: "018f3a7c", answer: answerYes, details: map[string]string{"network": `"acme"`, "mark": "ID begins 018f3a7c"}},
		{purpose: "device_admit", detail: "01234 56789", answer: answerFailed},
		{purpose: "device_admit", name: "acme", answer: answerFailed},
		{purpose: "device_admit", name: "acme", detail: "your phone", answer: answerFailed},
		{purpose: "device_admit", name: "acme", detail: "01234 5678\u0661", answer: answerFailed},
		{purpose: "device_admit", name: "acme", detail: "0123456789", answer: answerFailed},
		{purpose: "key_add", name: `acme" now`, answer: answerYes, details: map[string]string{"network": `"acme? now"`}},
		{purpose: "key_add", answer: answerFailed},
		{purpose: "key_add", name: "acme", detail: "ada", answer: answerFailed},
		{purpose: "enclave_root", name: `studio" now`, detail: `acme" now|run "echo 'a' $b" there`, answer: answerYes, details: map[string]string{"computer": `"studio? now"`, "network": `"acme? now"`, "act": `run "echo 'a' ?b" there`}},
		{purpose: "enclave_root", name: "studio", detail: "acme|open a terminal there", answer: answerYes, details: map[string]string{"computer": `"studio"`, "network": `"acme"`, "act": "open a terminal there"}},
		{purpose: "enclave_root", detail: "acme|open a terminal there", answer: answerFailed},
		{purpose: "enclave_root", name: "studio", detail: "acme", answer: answerFailed},
		{purpose: "enclave_root", name: "studio", detail: "|open a terminal there", answer: answerFailed},
		{purpose: "enclave_root", name: "studio", detail: "acme|" + strings.Repeat("d", actMaxCount+1), answer: answerFailed},
		{purpose: "auth_key", name: `acme" now`, detail: "5", answer: answerYes, details: map[string]string{"network": `"acme? now"`, "devices": "5 devices"}},
		{purpose: "auth_key", name: "acme", detail: "1", answer: answerYes, details: map[string]string{"network": `"acme"`, "devices": "1 device"}},
		{purpose: "auth_key", detail: "5", answer: answerFailed},
		{purpose: "auth_key", name: "acme", answer: answerFailed},
		{purpose: "auth_key", name: "acme", detail: "0", answer: answerFailed},
		{purpose: "auth_key", name: "acme", detail: "5 of your", answer: answerFailed},
		{purpose: "auth_key", name: "acme", detail: "12345678901", answer: answerFailed},
		{purpose: "network_start", name: `acme" now`, answer: answerYes, details: map[string]string{"network": `"acme? now"`}},
		{purpose: "network_start", answer: answerFailed},
		{purpose: "network_start", name: "acme", detail: "ada", answer: answerFailed},
		{purpose: "storage_move", name: `acme" now`, answer: answerYes, details: map[string]string{"network": `"acme? now"`}},
		{purpose: "storage_move", answer: answerFailed},
		{purpose: "storage_home", name: `acme" now`, answer: answerYes, details: map[string]string{"network": `"acme? now"`}},
		{purpose: "storage_home", answer: answerFailed},
		{purpose: "storage_move", name: "acme", detail: "ada", answer: answerFailed},
		{purpose: "storage_move_without", name: `nas" now`, answer: answerYes, details: map[string]string{"device": `"nas? now"`}},
		{purpose: "storage_move_without", answer: answerFailed},
		{purpose: "removed_delete", name: `phone" now`, answer: answerYes, details: map[string]string{"device": `"phone? now"`}},
		{purpose: "removed_delete", answer: answerFailed},
		{purpose: "storage_move_without", name: "nas", detail: "ada", answer: answerFailed},
		{purpose: "storage_move_leave", name: `nas" now`, detail: "put 2 folders in the <trash>", answer: answerYes, details: map[string]string{"device": `"nas? now"`, "folders": "put 2 folders in the ?trash?"}},
		{purpose: "storage_move_leave", name: "nas", answer: answerFailed},
		{purpose: "storage_move_leave", detail: "put 2 folders in the trash", answer: answerFailed},
		{purpose: "takeout", name: `acme" now`, detail: `/home/ada/a "copy" <b>`, answer: answerYes, details: map[string]string{"network": `"acme? now"`, "folder": `"/home/ada/a ?copy? ?b?"`}},
		{purpose: "takeout", name: "acme", answer: answerFailed},
		{purpose: "takeout", detail: "/home/ada/copy", answer: answerFailed},
		{purpose: "takeout_logins", name: "acme", detail: "/" + strings.Repeat("d", actMaxCount), answer: answerYes, details: map[string]string{"network": `"acme"`, "folder": `"/` + strings.Repeat("d", actMaxCount-1) + `…"`}},
		{purpose: "takeout_logins", name: "acme", detail: " ", answer: answerFailed},
		{purpose: "private_value", name: "https://registry.example:443", detail: "Registry|lead", answer: answerYes, details: map[string]string{"destination": "https://registry.example:443", "value": `"Registry"`, "asker": `for the agent "lead" on this computer`}},
		{purpose: "private_value_outside", name: "build-1 (hetzner)", detail: `Reg" <b>|le"ad`, answer: answerYes, details: map[string]string{"destination": "build-1 (hetzner)", "value": `"Reg? ?b?"`, "asker": `for the agent "le?ad" on this computer`}},
		{purpose: "private_value", name: "https://registry.example:443", detail: "Registry|", answer: answerYes, details: map[string]string{"destination": "https://registry.example:443", "value": `"Registry"`, "asker": "asked for on this computer"}},
		{purpose: "private_value", name: "https://registry.example:443", detail: "|lead", answer: answerFailed},
		{purpose: "private_value", detail: "Registry|lead", answer: answerFailed},
		{purpose: "private_value", name: "https://" + strings.Repeat("d", actMaxCount), detail: "Registry|lead", answer: answerFailed},
	} {
		self, checks := newTestUnlocker(&polkitResult{IsChallenge: true}, &polkitResult{IsAuthorized: true})
		answer, _ := self.Ask(c.purpose, c.name, c.detail, ":1.9")
		if answer != c.answer || answer == answerFailed && len(*checks) != 0 ||
			answer == answerYes && (len(*checks) != 2 || !maps.Equal((*checks)[1].details, c.details)) {
			t.Errorf("%s %q %q: %q, %+v", c.purpose, c.name, c.detail, answer, *checks)
		}
	}
}

// The files the packages install name what the program does, and no action keeps an answer for a later ask.
func TestPackagedFilesNameTheProgram(t *testing.T) {
	read := func(name string) string {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	policy := read("network.ur.unlock.policy")
	for _, action := range actions {
		if strings.Count(policy, `<action id="`+action+`">`) != 1 {
			t.Errorf("the policy does not hold %s once", action)
		}
	}
	if strings.Count(policy, "<action ") != len(actions) || strings.Count(policy, ">auth_self<") != 3*len(actions) ||
		strings.Count(policy, "$(login). ") != 7 || strings.Count(policy, " the device $(device), remove it from your network and $(folders). ") != 1 || strings.Count(policy, "$(device). ") != 1 ||
		strings.Count(policy, " the network $(network)") != 11 || strings.Count(policy, " make a key that lets $(devices) into the network $(network) without asking anybody. ") != 1 || strings.Count(policy, " another device into the network $(network), the one whose $(mark). ") != 1 ||
		// a login as root in an enclave, which names the cloud computer, its network and what the login does there
		strings.Count(policy, " log in as root to your cloud computer $(computer) in the network $(network), and $(act). Root can change everything there. ") != 1 ||
		strings.Count(policy, " into the folder $(folder), as files that any program on this computer can read. ") != 2 ||
		strings.Count(policy, ", with all your saved logins and their passwords, into the folder ") != 1 ||
		strings.Count(policy, " $(act), $(asker) (request $(code)). ") != len(requestPurposes) ||
		strings.Count(policy, " Your key approves this, and it lasts until you take it back in the app. ") != 2 ||
		strings.Count(policy, " Your key approves this: your network takes no approval by this computer's unlock alone. ") != 2 ||
		strings.Count(policy, " The agent had read content from outside. ") != 4 ||
		strings.Count(policy, " give the private value $(value) to $(destination), for one use, $(asker). ") != 2 ||
		strings.Count(policy, " Unlock only if you have read this request in the app or with \"ur secrets answer\".</message>") != 2 ||
		strings.Count(policy, " Unlock only if you asked for this just now.</message>") != len(actions)-len(requestPurposes)-2 ||
		strings.Count(policy, " Unlock only if you have read this request in the app or with \"ur approve\".</message>") != len(requestPurposes) ||
		strings.Count(policy, "<allow_") != 3*len(actions) {
		t.Error("an action asks for something else than the person's own password, or does not name what for")
	}
	if bus := read("network.ur.Unlock1.conf"); strings.Count(bus, "<allow ") != 2 || !strings.Contains(bus, `<allow own="`+unlockName+`"/>`) ||
		!strings.Contains(bus, `send_path="`+unlockPath+`" send_interface="`+unlockName+`" send_member="Ask"`) {
		t.Errorf("the bus's rules %s", bus)
	}
	service, unit := read("network.ur.Unlock1.service"), read("ur-unlock.service")
	if !strings.Contains(service, "\nName="+unlockName+"\n") || !strings.Contains(unit, "\nBusName="+unlockName+"\n") ||
		!strings.Contains(service, "\nExec=/usr/lib/urnetwork/ur-unlock\n") || !strings.Contains(unit, "\nExecStart=/usr/lib/urnetwork/ur-unlock\n") ||
		!strings.Contains(service, "\nSystemdService=ur-unlock.service\n") {
		t.Error("the bus and systemd start something else")
	}
}
