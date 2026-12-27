// ur enclave ls and show. These reads never provision, even if the card
// cannot reach the latest host observation.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The daemon reads the same cards the app uses.
const urEnclaveSummaryMethod = "enclave.list"

// The shared family owns ordering and docopt parsing.
func init() {
	registerUrEnclaveSubcommand(&urEnclaveSubcommand{
		words: []string{"ls"},
		usage: "  ur enclave ls [--network=<net>]",
		run:   runUrEnclaveSummary,
	})
	registerUrEnclaveSubcommand(&urEnclaveSubcommand{
		words: []string{"show"},
		usage: "  ur enclave show <name> [--network=<net>]",
		run:   runUrEnclaveSummary,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urEnclaveSummaryMethods)
}

// A name selects one of the network's member-owned cards.
type urEnclaveSummaryParams struct {
	Network string `json:"network,omitempty"`
	Locale  string `json:"locale,omitempty"`
	Name    string `json:"name,omitempty"`
}

// A control response contains a public view of each selected card.
type urEnclaveSummaryReply struct {
	Cards []*sidecar.EnclaveSummary `json:"cards"`
}

// The daemon's read path for the calling member.
type urEnclaveSummaryTarget interface {
	enclaveSummaries(ctx context.Context, call *sidecar.DaemonCall, params *urEnclaveSummaryParams) ([]*sidecar.EnclaveSummary, error)
}

// Use the network the person selected for both the list and the disclosure.
func (self *urDaemonNetwork) enclaveSummaries(ctx context.Context, call *sidecar.DaemonCall, params *urEnclaveSummaryParams) ([]*sidecar.EnclaveSummary, error) {
	running, err := self.enclaveNetwork(call, params.Network)
	if err != nil {
		return nil, err
	}
	return running.EnclaveSummaries(ctx, params.Name, params.Locale)
}

// One read method. Showing the card requires no host action.
func urEnclaveSummaryMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	reader, ok := target.(urEnclaveSummaryTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name: urEnclaveSummaryMethod,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urEnclaveSummaryParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			cards, err := reader.enclaveSummaries(ctx, call, params)
			if err != nil {
				return nil, err
			}
			return &urEnclaveSummaryReply{Cards: cards}, nil
		},
	}}
}

// Render unavailable facts explicitly and keep silence separate from stopping.
func urEnclaveSummaryLines(card *sidecar.EnclaveSummary) []string {
	value := func(text string) string {
		if text == "" {
			return "unavailable"
		}
		return sidecar.HarnessSanitizeLine(text)
	}
	state := value(card.State)
	if card.Unreachable {
		state += ", unreachable"
	}
	if card.StopCause != "" {
		state += ", reason " + value(card.StopCause)
	}
	protection := "label " + value(card.Label)
	if card.Badge != "" {
		protection = value(card.Badge)
	}
	if tier := urModelTierWords(card.Tier); tier != "" {
		protection += ", " + tier
		if card.TierOff {
			protection += " (this tier is off, so it gets no new work)"
		}
	}
	price := "unavailable"
	if card.HourNanoUsd > 0 {
		price = sidecar.EnclavePriceText(uint64(card.HourNanoUsd)) + " an hour"
	}
	keeper := "none"
	if card.Keeper != nil {
		keeper = card.Keeper.String()
	}
	lines := []string{
		fmt.Sprintf("%s (%s), incarnation %d, %s", value(card.Name), card.EnclaveId, card.Incarnation, state),
		fmt.Sprintf("  Role %s, address %s, private name %s", value(card.Role), value(card.Address), value(card.PrivateName)),
		fmt.Sprintf("  Shape %s, provider %s, %s", value(card.Shape), value(card.Provider), protection),
		fmt.Sprintf("  Price %s, egress %s, keeper %s", price, value(card.Egress), keeper),
	}
	if card.KeeperHint != "" {
		lines = append(lines, "  "+value(card.KeeperHint))
	}
	lines = append(lines, "  Disclosure "+value(card.Disclosure))
	for _, on := range card.Waits {
		lines = append(lines, "  Waits for "+value(on))
	}
	return lines
}

// A show must name exactly one saved enclave, even if its provider is down.
func runUrEnclaveSummary(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &urEnclaveSummaryParams{
		Network: urOptionString(options, "--network"), Name: urOptionString(options, "<name>"), Locale: urDisclosureLocale(cli),
	}
	if show, _ := options["show"].(bool); show && strings.TrimSpace(params.Name) == "" {
		return errors.New("an enclave name is required")
	}
	reply := &urEnclaveSummaryReply{}
	if err := cli.callDaemon(ctx, urEnclaveSummaryMethod, params, false, reply); err != nil {
		return err
	}
	if params.Name != "" && (len(reply.Cards) != 1 || reply.Cards[0] == nil || reply.Cards[0].Name != params.Name) {
		return sidecar.ErrEnclaveSettingsConflict
	}
	if len(reply.Cards) == 0 {
		cli.printf("no saved enclaves\n")
	}
	for _, card := range reply.Cards {
		if card == nil || card.EnclaveId == (sidecar.Id{}) {
			return sidecar.ErrEnclaveSettingsUnreadable
		}
		for _, line := range urEnclaveSummaryLines(card) {
			cli.printf("%s\n", line)
		}
	}
	return nil
}
