// ur cloud new, resume, start, stop and resize: makes a server in the person's own cloud at the terminal, and runs it, over
// the same daemon methods as an app's page (sdk's sidecar_cloud_progress.go). What isn't named by an option is asked for on
// /dev/tty, and nothing is made before the yes to the price. A making that was cut off goes on with ur cloud resume.
//
// AWS makes the server on a page of its own console, whose outputs hold a link back to the app. In a terminal the person
// copies that link and pastes it here. Google's sign-in comes back to the daemon by itself.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const (
	// How long the daemon's work on a server is left alone between two looks at it.
	urCloudLookInterval = 2 * time.Second
	// The hours of a month in a cloud's own monthly price, as the apps count them.
	urCloudMonthHours = 730
	urCloudGiB        = "GiB"
)

// Between two looks; a test looks sooner.
var urCloudLookWait = urCloudLookInterval

// The kinds, as the question names them, in the order it has them.
var urCloudKinds = []struct{ id, text string }{
	{sidecar.CloudKindIndexer, "keep mail and search going while your devices are off (an ordinary server, whose memory the cloud can read)"},
	{sidecar.CloudKindIndexerEnclave, "keep search going, sealed: your devices check the server before they let it in, and the cloud can't read its memory"},
	{sidecar.CloudKindAgentsEnclave, "run agents, sealed in the same way"},
}

// What the making does now, by the last step done.
var urCloudStepTexts = map[string]string{
	sidecar.CloudStepNone:     "making a one-time invite",
	sidecar.CloudStepInvite:   "making the server, its disk and its network",
	sidecar.CloudStepCreate:   "starting URnetwork's image",
	sidecar.CloudStepBoot:     "joining your network",
	sidecar.CloudStepEnroll:   "checking what it runs",
	sidecar.CloudStepEvidence: "waiting for your approval",
	sidecar.CloudStepAdmit:    "putting it to use",
}

// One answer on the terminal among rows, or the one that value names. A single row is taken without a question.
func (self *urCloudAct) choose(question string, value string, ids []string, texts []string) (string, error) {
	if value != "" {
		if !slices.Contains(ids, value) {
			return "", fmt.Errorf("%q isn't one of %s", sidecar.HarnessSanitizeLine(value), strings.Join(ids, ", "))
		}
		return value, nil
	}
	if len(ids) == 1 {
		return ids[0], nil
	}
	lines := []string{question}
	for i, text := range texts {
		lines = append(lines, fmt.Sprintf("  %d  %s", i+1, text))
	}
	if err := self.show(strings.Join(lines, "\n")); err != nil {
		return "", err
	}
	answer, err := self.ask("Number: ")
	if err != nil {
		return "", err
	}
	number, err := strconv.Atoi(answer)
	if err != nil || number < 1 || len(ids) < number {
		return "", errors.New("no such number, so nothing was made")
	}
	return ids[number-1], nil
}

// What the person wants made, asked for where the options don't say.
func (self *urCloudAct) spec(ctx context.Context, options docopt.Opts) (*sidecar.CloudCreateParams, error) {
	offers := []*sidecar.CloudOffer{}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodCloudClouds, &sidecar.DaemonCloudStackParams{Network: self.network}, false, &offers); err != nil {
		return nil, err
	}
	offers = slices.DeleteFunc(offers, func(offer *sidecar.CloudOffer) bool { return offer == nil })
	if len(offers) == 0 {
		return nil, errors.New("this is a test version of ur: it has none of the names that Google and AWS know it by, so it makes no server. A released ur does")
	}
	slices.SortFunc(offers, func(a *sidecar.CloudOffer, b *sidecar.CloudOffer) int { return strings.Compare(a.Cloud, b.Cloud) })
	clouds, names := []string{}, []string{}
	for _, offer := range offers {
		clouds, names = append(clouds, offer.Cloud), append(names, urCloudName(offer.Cloud)+", which bills you directly at its own prices")
	}
	cloud, err := self.choose("Where should the server run?", urOptionString(options, "--cloud"), clouds, names)
	if err != nil {
		return nil, err
	}
	offer := offers[slices.Index(clouds, cloud)]
	kinds, texts := []string{}, []string{}
	for _, kind := range urCloudKinds {
		if slices.Contains(offer.Kinds, kind.id) {
			kinds, texts = append(kinds, kind.id), append(texts, kind.text)
		}
	}
	kind, err := self.choose("What is it for?", urOptionString(options, "--kind"), kinds, texts)
	if err != nil {
		return nil, err
	}
	regions := slices.Sorted(slices.Values(offer.KindRegions[kind]))
	region, err := self.choose("In which region?", urOptionString(options, "--region"), regions, regions)
	if err != nil {
		return nil, err
	}
	shapes, sizes := slices.Sorted(slices.Values(offer.Shapes)), []string{}
	for _, shape := range shapes {
		sizes = append(sizes, strings.TrimPrefix(shape, "cpu-")+" processors")
	}
	shape, err := self.choose("How big?", urOptionString(options, "--size"), shapes, sizes)
	if err != nil {
		return nil, err
	}
	params := &sidecar.CloudCreateParams{Plan: sidecar.CloudPlanArgs{Cloud: cloud, Kind: kind, Shape: shape, Region: region}}
	// none is the smallest disk that the cloud's offer has, which the price's line then names
	if disk := urOptionString(options, "--disk"); disk != "" {
		if params.Plan.DataDiskGiB, err = strconv.ParseInt(disk, 10, 64); err != nil || params.Plan.DataDiskGiB <= 0 {
			return nil, errors.New("--disk is a whole number of GiB")
		}
	}
	if kind == sidecar.CloudKindAgentsEnclave {
		return params, nil
	}
	params.Store = urOptionBool(options, "--store")
	if params.Store && !offer.Store {
		return nil, errors.New("the network's storage can't move to a server of yours from here")
	}
	params.Services, err = self.services(ctx, urOptionString(options, "--services"), kind, params.Store)
	return params, err
}

// What the server does for the network, as an app's page has it: one that holds the store receives its mail, where another
// device holds it mail stays there, and an enclave in a person's own cloud gets none.
func (self *urCloudAct) services(ctx context.Context, named string, kind string, isStore bool) ([]string, error) {
	if named != "" {
		return strings.Split(named, ","), nil
	}
	if kind == sidecar.CloudKindIndexerEnclave {
		return []string{"mirror", "search"}, nil
	}
	if !isStore {
		reply := &sidecar.DaemonStorageReply{}
		if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodStorageStatus, &sidecar.DaemonStorageStatusParams{Network: self.network}, false, reply); err != nil {
			return nil, err
		}
		if reply.Storage == nil || reply.Storage.Mode != "hosted" {
			return []string{"mirror", "search"}, nil
		}
	}
	return []string{"mail", "mirror", "search"}, nil
}

// A price of the plan for the person to say yes to.
func urCloudPlanLines(plan *sidecar.CloudPlan) []string {
	name := urCloudName(plan.Cloud)
	lines := []string{fmt.Sprintf("%s, %s, %s, %d %s disk", name, sidecar.HarnessSanitizeLine(plan.Region), sidecar.HarnessSanitizeLine(plan.MachineType), plan.DataDiskGiB, urCloudGiB)}
	price := plan.Price
	if price == nil {
		return append(lines, name+" gave no price: look it up there before you go on. "+name+" bills you directly.")
	}
	cents := func(nanoUsdPerHour int64) string {
		return fmt.Sprintf("$%.2f", float64(nanoUsdPerHour)*urCloudMonthHours/1e9)
	}
	sum := price.VmNanoUsdPerHour + price.DiskNanoUsdPerHour + price.BootDiskNanoUsdPerHour + price.AddressNanoUsdPerHour
	line := fmt.Sprintf("about %s a month: server %s, disk %s", cents(sum), cents(price.VmNanoUsdPerHour), cents(price.DiskNanoUsdPerHour))
	if 0 < price.BootDiskNanoUsdPerHour {
		line += ", its own small disk " + cents(price.BootDiskNanoUsdPerHour)
	}
	if 0 < price.AddressNanoUsdPerHour {
		line += ", address " + cents(price.AddressNanoUsdPerHour)
	}
	from := name + "'s list prices"
	if price.TableDate != "" {
		from += " of " + sidecar.HarnessSanitizeLine(price.TableDate)
	}
	return append(lines, line, from+". Traffic comes on top. "+name+" bills you directly.")
}

// ur cloud new.
func (self *urCloudAct) make(ctx context.Context, options docopt.Opts) error {
	// without a terminal nothing starts, also no sign-in
	if err := self.show(""); err != nil {
		return err
	}
	params, err := self.spec(ctx, options)
	if err != nil {
		return err
	}
	if params.Plan.Cloud == sidecar.CloudGcp {
		// the project that it is made in, which its price is read under too
		self.status, self.cloud = &sidecar.CloudStackStatus{}, params.Plan.Cloud
		if err := self.signIn(ctx); err != nil {
			return err
		}
	}
	plan := &sidecar.CloudPlan{}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodCloudPlan, &sidecar.DaemonCloudPlanParams{Network: self.network, CloudPlanArgs: params.Plan}, false, plan); err != nil {
		return err
	}
	if err := self.show(strings.Join(urCloudPlanLines(plan), "\n")); err != nil {
		return err
	}
	confirmed, err := confirmOnTty(self.cli, "make this server?")
	if err != nil {
		return err
	}
	if !confirmed {
		self.cli.printf("nothing was made\n")
		return nil
	}
	// what was shown is what is made
	params.Plan.DataDiskGiB = plan.DataDiskGiB
	stackId := sidecar.NewId()
	params.NewStackId = &stackId
	self.cli.printf("%s\n", stackId)
	return self.follow(ctx, stackId, params)
}

// Goes on with a making until the server runs or the making stops with a reason. params is what is asked of the daemon
// next, nil only to look.
func (self *urCloudAct) follow(ctx context.Context, stackId sidecar.Id, params *sidecar.CloudCreateParams) (err error) {
	isEnded := false
	defer func() {
		if err == nil || ctx.Err() != nil {
			return
		}
		isEnded = isEnded || urCloudMakingEnds(urCloudErrorCode(err))
		if !isEnded {
			err = fmt.Errorf("%w\nGo on with it: ur cloud resume %s", err, stackId)
		}
		err = fmt.Errorf("%w\nDelete what was made, which may cost money: ur cloud delete %s", err, stackId)
	}()
	told := ""
	tell := func(text string) {
		if text != "" && text != told {
			told = text
			self.cli.printf("%s\n", text)
		}
	}
	for {
		result := &sidecar.CloudCreateResult{}
		if params != nil {
			if err := self.cli.callDaemonWithin(ctx, urCloudDeleteTimeout, sidecar.DaemonMethodCloudCreate, &sidecar.DaemonCloudCreateParams{Network: self.network, CloudCreateParams: *params}, true, result); err != nil {
				return err
			}
		} else {
			status := &sidecar.CloudStackStatus{}
			if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodCloudStatus, &sidecar.DaemonCloudStackParams{Network: self.network, StackId: stackId}, false, status); err != nil {
				return err
			}
			if status.Code != "" {
				isEnded = urCloudMakingEnds(status.Code)
				return errors.New(sidecar.HarnessSanitizeLine(status.Message))
			}
			result.Record, result.Running, result.Pending = status.Record, status.Running, status.Pending
		}
		if result.Record == nil || result.Record.StackId != stackId {
			return errors.New("the daemon answered another server")
		}
		if result.Record.Step == sidecar.CloudStepDesignate {
			tell("it runs")
			return nil
		}
		asked := params != nil
		params = &sidecar.CloudCreateParams{StackId: &stackId}
		switch {
		case result.Running:
			tell(urCloudStepTexts[result.Record.Step])
			params = nil
		case result.Pending == sidecar.CloudPendingSignIn:
			if result.SignIn != nil {
				if err := self.console(ctx, result.SignIn); err != nil {
					return err
				}
				continue
			}
			if asked {
				return errors.New("AWS's page wasn't opened")
			}
			continue
		case result.Pending != "":
			tell("it waits for your approval: ur approve, or an approving device of yours")
		case asked:
			return errors.New("the making stopped without a reason")
		default:
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(urCloudLookWait):
		}
	}
}

// Whether a making that stopped with code can't go on: the server isn't what it was to be, or an approver said no.
func urCloudMakingEnds(code string) bool {
	return code == sidecar.CloudCodeEvidence || code == sidecar.CloudCodeDenied
}

// The person makes the server on AWS's page, and pastes the link that its outputs show. A link that isn't this server's is
// asked for again while the page lasts.
func (self *urCloudAct) console(ctx context.Context, start *sidecar.CloudSignInStart) error {
	if err := self.show("Make it in the " + urCloudName(start.Cloud) + " console:\n\n  " + start.Url + "\n\nWhen it finishes, open its Outputs and copy the link behind Return to the app.\n"); err != nil {
		return err
	}
	// best effort, the page is printed already
	_ = urCloudOpenBrowser(start.Url)
	for {
		answer, err := self.ask("The link behind Return to the app: ")
		if err != nil {
			return err
		}
		if !time.Now().Before(time.UnixMilli(start.ExpiresMs)) {
			return errors.New("AWS's page has lapsed")
		}
		if !strings.HasPrefix(answer, "ur://cloud/aws") {
			if err := self.show("That isn't the link. It starts with ur://cloud/aws"); err != nil {
				return err
			}
			continue
		}
		end := &sidecar.DaemonCloudSignInEndParams{Network: self.network, SignInId: start.SignInId, Answer: answer}
		return self.cli.callDaemonWithin(ctx, self.signInWait(start), sidecar.DaemonMethodCloudSignInEnd, end, false, nil)
	}
}

// Starts, stops or resizes the server, signing in where the cloud asks for it. A resize names what stays as it is.
func (self *urCloudAct) run(ctx context.Context, options docopt.Opts) error {
	record := self.status.Record
	if record == nil || record.Resources == nil {
		return errors.New("only a server that was made is started, stopped or resized")
	}
	stack := &sidecar.DaemonCloudStackParams{Network: self.network, StackId: self.status.StackId}
	method, params, question, done := sidecar.DaemonMethodCloudStart, any(stack), "start this server? It costs money while it runs", "starting"
	switch {
	case urOptionBool(options, "stop"):
		method, question, done = sidecar.DaemonMethodCloudStop, "stop this server? Its disk and what it does for your network stay, and the disk goes on costing money", "stopping"
	case urOptionBool(options, "resize"):
		resize := &sidecar.DaemonCloudResizeParams{Network: self.network, StackId: self.status.StackId, Shape: record.Shape, DataDiskGiB: record.DataDiskGiB}
		if size := urOptionString(options, "--size"); size != "" {
			resize.Shape = size
		}
		if disk := urOptionString(options, "--disk"); disk != "" {
			var err error
			if resize.DataDiskGiB, err = strconv.ParseInt(disk, 10, 64); err != nil || resize.DataDiskGiB < record.DataDiskGiB {
				return fmt.Errorf("--disk is a whole number of GiB, at least the %d it has: a disk only grows", record.DataDiskGiB)
			}
		}
		if resize.Shape == record.Shape && resize.DataDiskGiB == record.DataDiskGiB {
			return errors.New("name what changes: --size, --disk or both")
		}
		plan := &sidecar.CloudPlan{}
		planParams := &sidecar.DaemonCloudPlanParams{Network: self.network, CloudPlanArgs: sidecar.CloudPlanArgs{
			Cloud: record.Cloud, Kind: record.Kind, Shape: resize.Shape, Region: record.Region, DataDiskGiB: resize.DataDiskGiB}}
		if err := self.signedIn(ctx, func() error {
			return self.cli.callDaemon(ctx, sidecar.DaemonMethodCloudPlan, planParams, false, plan)
		}); err != nil {
			return err
		}
		if err := self.show(strings.Join(urCloudPlanLines(plan), "\n")); err != nil {
			return err
		}
		method, params, question, done = sidecar.DaemonMethodCloudResize, resize, "resize this server? It stops while that is done", "resized"
	}
	confirmed, err := confirmOnTty(self.cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		self.cli.printf("nothing changed\n")
		return nil
	}
	if err := self.signedIn(ctx, func() error {
		var reply json.RawMessage
		return self.cli.callDaemonWithin(ctx, urCloudDeleteTimeout, method, params, true, &reply)
	}); err != nil {
		return err
	}
	self.cli.printf("%s\n", done)
	return nil
}

// Runs act, once more after the person's sign-in where the cloud asks for one.
func (self *urCloudAct) signedIn(ctx context.Context, act func() error) error {
	err := act()
	if !urCloudAsksSignIn(err) {
		return err
	}
	if err := self.signIn(ctx); err != nil {
		return err
	}
	return act()
}
