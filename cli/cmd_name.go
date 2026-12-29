// ur name (DESIGN-NAMES.md): the network's name as an identity. Claiming the name of one's X account, what somebody
// else's claim does and how to object, the cases, a claim by right, and a report. The server decides everything; the
// offer, the reasons and the dates here are its answers in words.
//
//	ur name                          GET /network/name
//	ur name claim                    a sign-in at X in the browser, for this one act, and the claim after a yes
//	ur name cancel                   the network's own claim is taken back
//	ur name object                   a claim on the network's name goes to a person
//	ur name hand-over <new_name>     the claimed name goes now, and the network has another one
//	ur name handle (show | hide)     whether others see the X account beside the name
//	ur name case <case_id> …         a case and the acts in it
//	ur name right …, ur name report  POST /names/claim and /names/report, which need no sign-in
//
// The browser's way back is a port on this computer alone. What comes there finishes the claim only together with the
// secret that this process holds and the person's own sign-in, so a copied address does nothing elsewhere.

package cli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The versions of the two notices this ur shows: what X learns, and who reads what is sent about a name.
const (
	urNameXNoticeVersion    = 1
	urNameSentNoticeVersion = 1
)

// The server's codes that ur says in its own words.
const (
	urNameCodeChanged = "changed"
	// what the return from X says of a no at X
	urNameXDenied         = "access_denied"
	urNameOutcomeFree     = "free"
	urNameOutcomeHeld     = "held"
	urNameOutcomePerson   = "person"
	urNameOutcomeMine     = "mine"
	urNamePlatform        = "terminal"
	urNameReturnPath      = "/x-name"
	urNameDefaultDeadline = 10 * time.Minute
)

// A test's browser.
var openUrNameBrowser = openUrcliBrowser

func init() {
	registerUrCommand(&urCommand{
		name: "name",
		usage: `  ur name [--network=<net>]
  ur name claim [--network=<net>]
  ur name cancel [--network=<net>]
  ur name object [--text=<text>] [--link=<url>]... [--network=<net>]
  ur name hand-over <new_name> [--network=<net>]
  ur name handle (show | hide) [--network=<net>]
  ur name case <case_id> [--network=<net>]
  ur name case <case_id> (answer | appeal) --text=<text> [--link=<url>]... [--network=<net>]
  ur name case <case_id> (more-time | withdraw | take) [--network=<net>]
  ur name right <name> --ground=<ground> --claimant=<who> --email=<address> [--mark=<mark>] [--office=<office>] [--number=<number>] [--for=<whom>] [--text=<text>] [--link=<url>]...
  ur name report <name> --what=<what> [--text=<text>] [--link=<url>]... [--email=<address>]`,
		summary: "your network's name: claim the one of your X account, answer a claim, or report a name",
		run:     runUrName,
	})
}

// ----- what the server answers -----

type urNameRefusal struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RetryAtMs int64  `json:"retry_at_ms"`
}

func (self *urNameRefusal) err() error {
	if self == nil {
		return nil
	}
	text := sidecar.HarnessSanitizeLine(self.Message)
	if 0 < self.RetryAtMs {
		text += " You can try again from " + urNameDay(self.RetryAtMs) + "."
	}
	return errors.New(text)
}

type urNameClaim struct {
	ClaimId  string `json:"claim_id"`
	Name     string `json:"name"`
	State    string `json:"state"`
	Reason   string `json:"reason"`
	MoveMs   int64  `json:"move_ms"`
	EndMs    int64  `json:"end_ms"`
	CaseId   string `json:"case_id"`
	NextName string `json:"next_name"`
	Objected bool   `json:"objected"`
}

type urNameAddress struct {
	Host    string `json:"host"`
	State   string `json:"state"`
	UntilMs int64  `json:"until_ms"`
	NoMail  bool   `json:"no_mail"`
}

type urNameStatus struct {
	Error       *urNameRefusal `json:"error"`
	NetworkName string         `json:"network_name"`
	CanAct      bool           `json:"can_act"`
	LabelHost   string         `json:"label_host"`
	Binding     *struct {
		Kind       string `json:"kind"`
		XHandle    string `json:"x_handle"`
		ShowHandle bool   `json:"show_handle"`
	} `json:"binding"`
	Claim  *urNameClaim `json:"claim"`
	Notice *urNameClaim `json:"notice"`
	Moved  *struct {
		Name       string `json:"name"`
		MoveMs     int64  `json:"move_ms"`
		FreeRename bool   `json:"free_rename"`
	} `json:"moved"`
	Address  *urNameAddress   `json:"address"`
	Retiring []*urNameAddress `json:"retiring"`
	Cases    []*struct {
		CaseId     string `json:"case_id"`
		Name       string `json:"name"`
		State      string `json:"state"`
		AnswerByMs int64  `json:"answer_by_ms"`
	} `json:"cases"`
}

type urNameOffer struct {
	Error              *urNameRefusal `json:"error"`
	ProofId            string         `json:"proof_id"`
	XHandle            string         `json:"x_handle"`
	Name               string         `json:"name"`
	Outcome            string         `json:"outcome"`
	Reason             string         `json:"reason"`
	MoveMs             int64          `json:"move_ms"`
	RetryAtMs          int64          `json:"retry_at_ms"`
	CurrentName        string         `json:"current_name"`
	CurrentHostUntilMs int64          `json:"current_host_until_ms"`
}

type urNameDone struct {
	Error  *urNameRefusal `json:"error"`
	CaseId string         `json:"case_id"`
}

type urNameCase struct {
	CaseId       string `json:"case_id"`
	Name         string `json:"name"`
	State        string `json:"state"`
	Ground       string `json:"ground"`
	Mark         string `json:"mark"`
	MarkOffice   string `json:"mark_office"`
	MarkNumber   string `json:"mark_number"`
	ProfileToken string `json:"profile_token"`
	AnswerByMs   int64  `json:"answer_by_ms"`
	DecideByMs   int64  `json:"decide_by_ms"`
	AppealByMs   int64  `json:"appeal_by_ms"`
	TakeByMs     int64  `json:"take_by_ms"`
	CanAnswer    bool   `json:"can_answer"`
	CanExtend    bool   `json:"can_extend"`
	CanAppeal    bool   `json:"can_appeal"`
	CanWithdraw  bool   `json:"can_withdraw"`
	CanTake      bool   `json:"can_take"`
	Entries      []*struct {
		TimeMs int64    `json:"time_ms"`
		By     string   `json:"by"`
		Kind   string   `json:"kind"`
		Text   string   `json:"text"`
		Links  []string `json:"links"`
	} `json:"entries"`
	Decision *urNameDecision `json:"decision"`
	Appeal   *struct {
		TimeMs   int64           `json:"time_ms"`
		Decision *urNameDecision `json:"decision"`
	} `json:"appeal"`
}

type urNameDecision struct {
	Outcome string `json:"outcome"`
	Reason  string `json:"reason"`
	TimeMs  int64  `json:"time_ms"`
	MoveMs  int64  `json:"move_ms"`
}

func urNameDay(ms int64) string {
	return urAdminTeamDay(time.UnixMilli(ms))
}

// The server's reasons in words, one line each. One this ur doesn't know is said by its id.
var urNameReasons = map[string]string{
	"brand":       "it is the name of a known brand",
	"claim_open":  "you have a claim open already",
	"decided":     "a person decided about this name before",
	"handed_over": "the network that had it picked a new name",
	"limit":       "a name that someone has can be claimed once in 30 days",
	"objected":    "the network that has the name objected",
	"open_case":   "there is an open case about this name",
	"other_claim": "someone else's claim on it is open",
	"other_x":     "the name was claimed with another X account before",
	"paused":      "a person is looking at this claim",
	"refused":     "a person decided that the name stays where it is",
	"released":    "a network gave it up lately",
	"reserved":    "nobody can have this name",
	"same_x":      "another network has the name with this X account, and it moves at once if that network agrees",
	"shape":       "a network name can't start or end with a hyphen, or have two in its third and fourth place",
	"short":       "a network name has at least 5 characters",
	"standing":    "your network is restricted, so it can't claim a name",
	"time":        "nobody objected in 7 days",
	"x_gone":      "X doesn't show your account any more",
	"x_new":       "your X account is less than 90 days old",
	"x_parody":    "X marks your account as parody",
	"x_renamed":   "your X account has another handle now",
	"x_unread":    "X didn't answer for 3 days, so nothing moved",
}

func urNameReason(id string) string {
	if text, ok := urNameReasons[id]; ok {
		return text
	}
	return sidecar.HarnessSanitizeLine(id)
}

// ----- the command -----

func runUrName(ctx context.Context, cli *urCli, options docopt.Opts) error {
	switch {
	case urOptionBool(options, "report"), urOptionBool(options, "right"):
		return runUrNameForm(ctx, cli, options)
	}
	why := "Sign in to see your network's name."
	var run func(person *urPersonSignIn) error
	switch {
	case urOptionBool(options, "claim"):
		why = "Sign in to claim the network name of your X account."
		run = func(person *urPersonSignIn) error { return runUrNameClaim(ctx, cli, person) }
	case urOptionBool(options, "cancel"):
		why = "Sign in to take your claim back."
		run = func(person *urPersonSignIn) error { return runUrNameCancel(ctx, cli, person) }
	case urOptionBool(options, "object"):
		why = "Sign in to object to a claim on your network's name."
		run = func(person *urPersonSignIn) error { return runUrNameObject(ctx, cli, person, options) }
	case urOptionBool(options, "hand-over"):
		why = "Sign in to give your network another name."
		run = func(person *urPersonSignIn) error {
			return runUrNameHandOver(ctx, cli, person, urOptionString(options, "<new_name>"))
		}
	case urOptionBool(options, "handle"):
		why = "Sign in to change who sees your X account."
		run = func(person *urPersonSignIn) error {
			return runUrNameHandle(ctx, cli, person, urOptionBool(options, "show"))
		}
	case urOptionBool(options, "case"):
		why = "Sign in to open the case."
		run = func(person *urPersonSignIn) error { return runUrNameCase(ctx, cli, person, options) }
	default:
		run = func(person *urPersonSignIn) error { return runUrNameShow(ctx, cli, person) }
	}
	return runUrAsPerson(ctx, cli, why, urOptionString(options, "--network"), run)
}

func readUrName(ctx context.Context, person *urPersonSignIn) (*urNameStatus, error) {
	status := &urNameStatus{}
	if err := person.send(ctx, http.MethodGet, "/network/name", nil, status); err != nil {
		return nil, err
	}
	return status, status.Error.err()
}

func runUrNameShow(ctx context.Context, cli *urCli, person *urPersonSignIn) error {
	status, err := readUrName(ctx, person)
	if err != nil {
		return err
	}
	cli.printf("%s\n", sidecar.HarnessSanitizeLine(status.NetworkName))
	if status.LabelHost != "" {
		cli.printf("address that never changes  %s\n", sidecar.HarnessSanitizeLine(status.LabelHost))
	}
	if binding := status.Binding; binding != nil && binding.XHandle != "" {
		shown := "only you see this"
		if binding.ShowHandle {
			shown = "others see this too"
		}
		cli.printf("claimed with X              @%s, %s\n", sidecar.HarnessSanitizeLine(binding.XHandle), shown)
	}
	for _, address := range append([]*urNameAddress{status.Address}, status.Retiring...) {
		if address == nil {
			continue
		}
		line := "address by the name         " + sidecar.HarnessSanitizeLine(address.Host)
		if address.UntilMs != 0 {
			line += ", until " + urNameDay(address.UntilMs)
		}
		if address.NoMail {
			line += ", takes no mail"
		}
		cli.printf("%s\n", line)
	}
	if moved := status.Moved; moved != nil {
		cli.printf("%s moved to another network on %s.\n", sidecar.HarnessSanitizeLine(moved.Name), urNameDay(moved.MoveMs))
	}
	if notice := status.Notice; notice != nil {
		cli.printf("\nSomeone claimed %s.", sidecar.HarnessSanitizeLine(notice.Name))
		if notice.State == "waiting" && notice.MoveMs != 0 {
			cli.printf(" It goes to them on %s unless you object: ur name object.\n", urNameDay(notice.MoveMs))
			cli.printf("If you do nothing, your new name is %s. To pick one yourself: ur name hand-over <new_name>.\n", sidecar.HarnessSanitizeLine(notice.NextName))
		} else {
			cli.printf(" A person decides, and the name stays yours until then.\n")
		}
		cli.printf("Your network, devices, files and plan stay yours.\n")
	}
	if claim := status.Claim; claim != nil {
		cli.printf("\n%s\n", claim.line())
	}
	if 0 < len(status.Cases) {
		cli.printf("\ncases\n")
	}
	for _, nameCase := range status.Cases {
		if nameCase == nil {
			continue
		}
		line := fmt.Sprintf("%s  %s  %s", sidecar.HarnessSanitizeLine(nameCase.CaseId), sidecar.HarnessSanitizeLine(nameCase.Name), sidecar.HarnessSanitizeLine(nameCase.State))
		if nameCase.AnswerByMs != 0 {
			line += "  answer by " + urNameDay(nameCase.AnswerByMs)
		}
		cli.printf("%s\n", line)
	}
	return nil
}

func (self *urNameClaim) line() string {
	name := sidecar.HarnessSanitizeLine(self.Name)
	switch {
	case self.State == "waiting" && self.MoveMs != 0:
		return fmt.Sprintf("Your claim: %s is yours on %s unless its holder objects.", name, urNameDay(self.MoveMs))
	case self.State == "person":
		return fmt.Sprintf("Your claim: a person decides about %s.", name)
	case self.State == "moved":
		return fmt.Sprintf("%s is your network's name.", name)
	case self.State == "cancelled":
		return fmt.Sprintf("Your claim on %s was taken back.", name)
	}
	return fmt.Sprintf("Your claim on %s ended: %s.", name, urNameReason(self.Reason))
}

// ----- the claim by an X account -----

// What the browser brings back.
type urNameReturn struct {
	code  string
	error string
}

func runUrNameClaim(ctx context.Context, cli *urCli, person *urPersonSignIn) error {
	status, err := readUrName(ctx, person)
	if err != nil {
		return err
	}
	if !status.CanAct {
		return errors.New("only an Owner or Admin can claim a name")
	}
	if confirmed, err := person.confirm(cli, "Go to X?",
		"What X learns: that you use URnetwork, when you sign in there and when we check your handle.",
		"What we keep: your X user ID, your handle at each check, and the day your X account was made. X asks to let us read posts because it requires that for this. We never read them, and we keep no access.",
		"If the name is free, it's yours at once. If someone has it, we tell them and they have 7 days to object. A person decides some claims.",
		"Signing in at X changes nothing by itself. You see the name first and then decide.",
	); err != nil || !confirmed {
		return err
	}
	offer, err := proveUrNameX(ctx, cli, person)
	if err != nil {
		return err
	}
	for {
		handle := "@" + sidecar.HarnessSanitizeLine(offer.XHandle)
		name := sidecar.HarnessSanitizeLine(offer.Name)
		lines := []string{}
		switch offer.Outcome {
		case urNameOutcomeFree:
			lines = append(lines, fmt.Sprintf("%s is free. Claim it and it's your network's name at once.", name))
		case urNameOutcomeHeld:
			lines = append(lines, fmt.Sprintf("Another network has %s. We tell it today. The name is yours on %s unless it objects.", name, urNameDay(offer.MoveMs)))
		case urNameOutcomePerson:
			lines = append(lines, fmt.Sprintf("A person decides about %s.", name))
		case urNameOutcomeMine:
			lines = append(lines, fmt.Sprintf("%s is your network's name already. Claiming it ties it to your X account.", name))
		default:
			if name == "" {
				return fmt.Errorf("%s can't be a network name: %s", handle, urNameReason(offer.Reason))
			}
			text := fmt.Sprintf("you can't claim %s with X: %s", name, urNameReason(offer.Reason))
			if offer.RetryAtMs != 0 {
				text += ". You can claim it from " + urNameDay(offer.RetryAtMs)
			}
			return errors.New(text)
		}
		if offer.Reason != "" && offer.Outcome != urNameOutcomeMine {
			lines = append(lines, "Why: "+urNameReason(offer.Reason)+".")
		}
		if offer.Outcome != urNameOutcomeMine {
			lines = append(lines, fmt.Sprintf("You give up %s.", sidecar.HarnessSanitizeLine(offer.CurrentName)))
			if offer.CurrentHostUntilMs != 0 {
				lines = append(lines, fmt.Sprintf("Its address answers until %s.", urNameDay(offer.CurrentHostUntilMs)))
			}
		}
		if confirmed, err := person.confirm(cli, "Claim "+name+"?", lines...); err != nil || !confirmed {
			return err
		}
		answer := &struct {
			Error *urNameRefusal `json:"error"`
			Claim *urNameClaim   `json:"claim"`
			Offer *urNameOffer   `json:"offer"`
		}{}
		if err := person.send(ctx, http.MethodPost, "/network/name/claim", map[string]any{
			"proof_id": offer.ProofId, "name": offer.Name, "outcome": offer.Outcome, "reason": offer.Reason,
		}, answer); err != nil {
			return err
		}
		if answer.Error != nil && answer.Error.Code == urNameCodeChanged && answer.Offer != nil {
			cli.printf("Something changed since you looked.\n")
			offer = answer.Offer
			continue
		}
		if err := answer.Error.err(); err != nil {
			return err
		}
		if answer.Claim == nil {
			return errors.New("the server didn't say that it was done. Look at ur name before you run this again")
		}
		cli.printf("%s\n", answer.Claim.line())
		return nil
	}
}

// Signs in at X in the browser, and answers which name goes with the account here.
func proveUrNameX(ctx context.Context, cli *urCli, person *urPersonSignIn) (*urNameOffer, error) {
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		return nil, err
	}
	secret := hex.EncodeToString(secretBytes)
	digest := sha256.Sum256([]byte(secret))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	started := &struct {
		Error    *urNameRefusal `json:"error"`
		FlowId   string         `json:"flow_id"`
		Url      string         `json:"url"`
		State    string         `json:"state"`
		ExpireMs int64          `json:"expire_ms"`
	}{}
	defer listener.Close()
	if err := person.send(ctx, http.MethodPost, "/network/name/x-start", map[string]any{
		"platform": urNamePlatform, "return_port": listener.Addr().(*net.TCPAddr).Port, "secret_sha256": hex.EncodeToString(digest[:]),
		"consent": true, "disclosure_version": urNameXNoticeVersion,
	}, started); err != nil {
		return nil, err
	}
	if err := started.Error.err(); err != nil {
		return nil, err
	}
	xUrl, err := url.Parse(started.Url)
	if err != nil || xUrl.Scheme != "https" || started.FlowId == "" || started.State == "" {
		return nil, errors.New("the server answered no address at X")
	}
	returns := make(chan *urNameReturn, 1)
	server := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: urNameReturnHandler(started.State, returns)}
	go server.Serve(listener)
	defer server.Close()

	cli.printf("Finish in your browser. If it doesn't open, open:\n\n  %s\n\n", xUrl.String())
	if err := openUrNameBrowser(xUrl.String()); err != nil {
		cli.printf("ur couldn't open a browser: open the address above.\n")
	}
	deadline := urNameDefaultDeadline
	if left := time.Until(time.UnixMilli(started.ExpireMs)); 0 < left && left < deadline {
		deadline = left
	}
	timer := time.NewTimer(deadline)
	defer timer.Stop()
	var back *urNameReturn
	select {
	case back = <-returns:
	case <-timer.C:
		return nil, errors.New("this took too long, and nothing changed. Start again")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if back.error != "" {
		if back.error == urNameXDenied {
			return nil, errors.New("the sign-in at X was cancelled, and nothing changed")
		}
		return nil, errors.New("X didn't answer, and nothing changed. Try again")
	}
	offer := &urNameOffer{}
	if err := person.send(ctx, http.MethodPost, "/network/name/x-finish", map[string]any{
		"flow_id": started.FlowId, "secret": secret, "code": back.code,
	}, offer); err != nil {
		return nil, err
	}
	return offer, offer.Error.err()
}

// Takes one return of the flow that ur began, and nothing else.
func urNameReturnHandler(state string, returns chan<- *urNameReturn) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Method != http.MethodGet || r.URL.Path != urNameReturnPath {
			http.NotFound(w, r)
			return
		}
		query := r.URL.Query()
		back := &urNameReturn{code: query.Get("code"), error: query.Get("error")}
		if query.Get("state") != state || back.code == "" && back.error == "" {
			http.Error(w, "This is not the sign-in ur is waiting for.", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		writeUrReturnPage(w, `<!doctype html><meta charset="utf-8"><title>ur</title><p>Go back to your terminal. You can close this window.</p>`)
		select {
		case returns <- back:
		default:
		}
	})
}

// ----- the acts -----

func runUrNameAct(ctx context.Context, person *urPersonSignIn, path string, body map[string]any) (*urNameDone, error) {
	done := &urNameDone{}
	if err := person.send(ctx, http.MethodPost, path, body, done); err != nil {
		return nil, err
	}
	return done, done.Error.err()
}

func runUrNameCancel(ctx context.Context, cli *urCli, person *urPersonSignIn) error {
	status, err := readUrName(ctx, person)
	if err != nil {
		return err
	}
	if status.Claim == nil || status.Claim.EndMs != 0 {
		return errors.New("you have no claim open")
	}
	if confirmed, err := person.confirm(cli, fmt.Sprintf("Take your claim on %s back?", sidecar.HarnessSanitizeLine(status.Claim.Name))); err != nil || !confirmed {
		return err
	}
	if _, err := runUrNameAct(ctx, person, "/network/name/claim-cancel", map[string]any{"claim_id": status.Claim.ClaimId}); err != nil {
		return err
	}
	cli.printf("the claim was taken back\n")
	return nil
}

func readUrNameNotice(ctx context.Context, person *urPersonSignIn) (*urNameClaim, error) {
	status, err := readUrName(ctx, person)
	if err != nil {
		return nil, err
	}
	if status.Notice == nil {
		return nil, errors.New("nobody claims your network's name")
	}
	return status.Notice, nil
}

// Who reads what is sent about a name, before it is sent.
var urNameSentNotice = []string{
	"What you send here isn't end-to-end encrypted. URnetwork's people read it, and an AI agent on our own machines helps them. Nobody reads anything else of yours.",
	"The other side sees the grounds and the public links, never your words or your contact address. The record stays until 13 months after the case closes.",
}

func runUrNameObject(ctx context.Context, cli *urCli, person *urPersonSignIn, options docopt.Opts) error {
	notice, err := readUrNameNotice(ctx, person)
	if err != nil {
		return err
	}
	name := sidecar.HarnessSanitizeLine(notice.Name)
	if confirmed, err := person.confirm(cli, fmt.Sprintf("Object to the claim on %s?", name), append(slices.Clone(urNameSentNotice),
		"A person decides then, and your name stays until that.")...); err != nil || !confirmed {
		return err
	}
	done, err := runUrNameAct(ctx, person, "/network/name/object", map[string]any{
		"claim_id": notice.ClaimId, "text": urOptionString(options, "--text"), "links": urOptionStrings(options, "--link"),
		"disclosure_version": urNameSentNoticeVersion,
	})
	if err != nil {
		return err
	}
	cli.printf("You objected. A person decides, and %s stays yours until then.\n", name)
	if done.CaseId != "" {
		cli.printf("the case: ur name case %s\n", sidecar.HarnessSanitizeLine(done.CaseId))
	}
	return nil
}

func runUrNameHandOver(ctx context.Context, cli *urCli, person *urPersonSignIn, newName string) error {
	notice, err := readUrNameNotice(ctx, person)
	if err != nil {
		return err
	}
	answer := &struct {
		Error       *urNameRefusal `json:"error"`
		NetworkName string         `json:"network_name"`
		MailUntilMs int64          `json:"mail_until_ms"`
	}{}
	body := map[string]any{"claim_id": notice.ClaimId, "name": notice.Name, "new_name": newName, "check_only": true}
	if err := person.send(ctx, http.MethodPost, "/network/name/hand-over", body, answer); err != nil {
		return err
	}
	if err := answer.Error.err(); err != nil {
		return err
	}
	name, checked := sidecar.HarnessSanitizeLine(notice.Name), sidecar.HarnessSanitizeLine(answer.NetworkName)
	lines := []string{fmt.Sprintf("%s goes to the claimant now. You can't take this back.", name)}
	if answer.MailUntilMs != 0 {
		lines = append(lines, fmt.Sprintf("Mail to your old address arrives until %s.", urNameDay(answer.MailUntilMs)))
	}
	if confirmed, err := person.confirm(cli, fmt.Sprintf("Change your network's name to %s and give up %s?", checked, name), lines...); err != nil || !confirmed {
		return err
	}
	delete(body, "check_only")
	answer.Error, answer.NetworkName = nil, ""
	if err := person.send(ctx, http.MethodPost, "/network/name/hand-over", body, answer); err != nil {
		return err
	}
	if err := answer.Error.err(); err != nil {
		return err
	}
	cli.printf("your network is now called %s\n", sidecar.HarnessSanitizeLine(answer.NetworkName))
	return nil
}

func runUrNameHandle(ctx context.Context, cli *urCli, person *urPersonSignIn, show bool) error {
	if _, err := runUrNameAct(ctx, person, "/network/name/show-handle", map[string]any{"show": show}); err != nil {
		return err
	}
	if show {
		cli.printf("others see your X account beside your network's name\n")
	} else {
		cli.printf("only you see your X account beside your network's name\n")
	}
	return nil
}

// ----- a case -----

var urNameCaseStates = map[string]string{
	"checking":   "being checked",
	"incomplete": "waits for more from the claimant",
	"answering":  "waits for the answer of the network that has the name",
	"deciding":   "a person decides",
	"decided":    "decided",
	"appealed":   "another person looks at the appeal",
	"closed":     "closed",
}

var urNameEntryKinds = map[string]string{
	"opened": "opened the case", "message": "wrote", "ask": "asked", "notice": "told the network that has the name", "answer": "answered",
	"objection": "objected", "extended": "took 7 more days", "withdrawn": "took the claim back", "frozen": "holds the name still",
	"hidden": "keeps the name out of public lists", "shown": "shows the name again", "moved": "moved the name",
}

var urNameOutcomes = map[string]string{
	"upheld": "the name goes to the claimant", "refused": "the name stays where it is", "dismissed": "the network keeps the name",
	"rename": "the network needs another name", "kept": "the decision stands", "reversed": "the decision doesn't count any more",
}

func urNameWord(words map[string]string, id string) string {
	if word, ok := words[id]; ok {
		return word
	}
	return sidecar.HarnessSanitizeLine(id)
}

func runUrNameCase(ctx context.Context, cli *urCli, person *urPersonSignIn, options docopt.Opts) error {
	caseId, err := sidecar.ParseId(urOptionString(options, "<case_id>"))
	if err != nil {
		return errors.New("a case is named by its id, which ur name lists")
	}
	answer := &struct {
		Error *urNameRefusal `json:"error"`
		Case  *urNameCase    `json:"case"`
	}{}
	read := func(path string, body map[string]any) error {
		answer.Error, answer.Case = nil, nil
		if err := person.send(ctx, http.MethodPost, path, body, answer); err != nil {
			return err
		}
		if err := answer.Error.err(); err != nil {
			return err
		}
		if answer.Case == nil {
			return errors.New("the server answered no case")
		}
		return nil
	}
	if err := read("/names/case", map[string]any{"case_id": caseId}); err != nil {
		return err
	}
	name := sidecar.HarnessSanitizeLine(answer.Case.Name)
	act, question, lines := "", "", []string{}
	switch {
	case urOptionBool(options, "answer"):
		act, question, lines = "answer", "Send this answer?", urNameSentNotice
	case urOptionBool(options, "appeal"):
		act, question, lines = "appeal", fmt.Sprintf("Appeal the decision about %s?", name), append(slices.Clone(urNameSentNotice), "Another person decides then.")
	case urOptionBool(options, "more-time"):
		act, question, lines = "extend", "Take 7 more days to answer?", []string{"You can do this once."}
	case urOptionBool(options, "withdraw"):
		act, question = "withdraw", fmt.Sprintf("Take your claim on %s back?", name)
	case urOptionBool(options, "take"):
		act, question, lines = "take", fmt.Sprintf("Take %s for your network?", name), []string{"Your network gives up the name it has."}
	}
	if act != "" {
		if confirmed, err := person.confirm(cli, question, lines...); err != nil || !confirmed {
			return err
		}
		if err := read("/names/case-act", map[string]any{
			"case_id": caseId, "act": act, "act_id": sidecar.NewId(), "text": urOptionString(options, "--text"),
			"links": urOptionStrings(options, "--link"), "disclosure_version": urNameSentNoticeVersion,
		}); err != nil {
			return err
		}
	}
	printUrNameCase(cli, answer.Case)
	return nil
}

func printUrNameCase(cli *urCli, nameCase *urNameCase) {
	line := sidecar.HarnessSanitizeLine
	cli.printf("%s  %s\n", line(nameCase.Name), urNameWord(urNameCaseStates, nameCase.State))
	if nameCase.Mark != "" {
		cli.printf("the mark: %s %s %s\n", line(nameCase.Mark), line(nameCase.MarkOffice), line(nameCase.MarkNumber))
	}
	if nameCase.ProfileToken != "" {
		cli.printf("put this on your official website or profile until the decision: %s\n", line(nameCase.ProfileToken))
	}
	for _, entry := range nameCase.Entries {
		if entry == nil {
			continue
		}
		by := map[string]string{"you": "you", "team": "URnetwork", "other_side": "the other side"}[entry.By]
		if by == "" {
			by = "URnetwork"
		}
		cli.printf("%s  %s %s\n", urNameDay(entry.TimeMs), by, urNameWord(urNameEntryKinds, entry.Kind))
		for _, text := range strings.Split(entry.Text, "\n") {
			if text = line(text); text != "" {
				cli.printf("    %s\n", text)
			}
		}
		for _, link := range entry.Links {
			cli.printf("    %s\n", line(link))
		}
	}
	decided := func(decision *urNameDecision) {
		if decision == nil {
			return
		}
		cli.printf("%s  %s: %s\n", urNameDay(decision.TimeMs), urNameWord(urNameOutcomes, decision.Outcome), line(decision.Reason))
		if decision.MoveMs != 0 {
			cli.printf("    the name moves on %s\n", urNameDay(decision.MoveMs))
		}
	}
	decided(nameCase.Decision)
	if nameCase.Appeal != nil {
		cli.printf("%s  the decision was appealed\n", urNameDay(nameCase.Appeal.TimeMs))
		decided(nameCase.Appeal.Decision)
	}
	id := line(nameCase.CaseId)
	for _, can := range []struct {
		can  bool
		by   int64
		text string
	}{
		{nameCase.CanAnswer, nameCase.AnswerByMs, "answer: ur name case " + id + " answer --text=<text>"},
		{nameCase.CanExtend, 0, "take 7 more days: ur name case " + id + " more-time"},
		{nameCase.CanAppeal, nameCase.AppealByMs, "appeal: ur name case " + id + " appeal --text=<text>"},
		{nameCase.CanTake, nameCase.TakeByMs, "take the name: ur name case " + id + " take"},
		{nameCase.CanWithdraw, 0, "take the claim back: ur name case " + id + " withdraw"},
	} {
		if !can.can {
			continue
		}
		if can.by != 0 {
			cli.printf("you can, until %s, %s\n", urNameDay(can.by), can.text)
		} else {
			cli.printf("you can %s\n", can.text)
		}
	}
}

// ----- the forms that need no account -----

func runUrNameForm(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if under, err := urInstallUnderHarness(ctx, cli); err != nil || under {
		return errUrPersonHarness
	}
	name := urOptionString(options, "<name>")
	body := map[string]any{
		"act_id": sidecar.NewId(), "name": name, "text": urOptionString(options, "--text"), "links": urOptionStrings(options, "--link"),
		"contact_email": urOptionString(options, "--email"), "disclosure_version": urNameSentNoticeVersion,
	}
	path, question, said := "/names/report", fmt.Sprintf("Report %s?", sidecar.HarnessSanitizeLine(name)), "Thanks. A person reviews every report."
	lines := slices.Clone(urNameSentNotice)
	if urOptionBool(options, "right") {
		ground := urOptionString(options, "--ground")
		if !slices.Contains([]string{"registered", "unregistered", "likeness"}, ground) {
			return errors.New("--ground is registered for a registered mark, unregistered for a mark in use, or likeness for your own name")
		}
		body["ground"], body["mark"], body["mark_office"], body["mark_number"] = ground, urOptionString(options, "--mark"), urOptionString(options, "--office"), urOptionString(options, "--number")
		body["claimant_name"], body["represents"] = urOptionString(options, "--claimant"), urOptionString(options, "--for")
		path, question = "/names/claim", fmt.Sprintf("Claim %s by your right to it?", sidecar.HarnessSanitizeLine(name))
		said = "Your claim is in. We sent you an email with a link to the case. Keep it: the link opens the case."
		lines = append(lines, "It's free. A person reviews every claim, and the network that has the name can answer for 20 days.")
	} else {
		what := urOptionString(options, "--what")
		if !slices.Contains([]string{"impersonation", "phishing", "hate", "other"}, what) {
			return errors.New("--what is impersonation, phishing, hate or other")
		}
		body["category"], body["place"] = what, "site"
		lines = append(lines, "We remove your text after the first review. A report never gives you the name.")
	}
	person, err := newUrPersonSignIn(cli)
	if err != nil {
		return err
	}
	if confirmed, err := person.confirm(cli, question, lines...); err != nil || !confirmed {
		return err
	}
	if _, err := runUrNameAct(ctx, person, path, body); err != nil {
		return err
	}
	cli.printf("%s\n", said)
	return nil
}
