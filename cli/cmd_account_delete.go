// ur account delete: the person's account goes for good, with what the apps' own sheet says and asks (owner decisions
// 1167, 1430; DESIGN-UI.md D-UI-141).
//
//	sign in   on the terminal, for this command alone (person_sign_in.go): the server takes the deletion from a sign-in
//	          of now, never from an API key, an agent or an admin token
//	read      what goes and where it is kept (GET /sidecar/availability, /network/usage), what is still billed (GET
//	          /subscription/details) and what this computer hasn't saved. What couldn't be read is said, never left out
//	type      the account's own name, letter by letter, on /dev/tty. There is no --yes
//	delete    POST /auth/network-delete, once. An answer that was lost is said to be that
//	erase     what this computer keeps of the deleted network, its keys first, as the apps do (cmd_erase.go). The daemon
//	          asks the server itself whether the account is gone. Other networks here stay

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	urAccountDeletePath        = "/auth/network-delete"
	urAccountSubscriptionsPath = "/subscription/details?account_deletion=true"
	// one day of usage: the fewest the route answers with
	urAccountUsagePath        = "/network/usage?count=1"
	urAccountAvailabilityPath = "/sidecar/availability"
)

// Where the account's mail, saved logins, sessions and files are, as the server says it.
type urAccountStorage int

const (
	// a part may be in each place, or it couldn't be read
	urAccountStorageEither urAccountStorage = iota
	urAccountStorageNone
	urAccountStorageHosted
	urAccountStorageOwnDevices
)

var urAccountStorageWords = map[urAccountStorage]string{
	urAccountStorageEither:     "If your personal network has mail, saved logins, bot sessions or files, you lose them for good: what URnetwork stores and what is on this device is deleted, and nothing can open what is on your other devices any more.",
	urAccountStorageHosted:     "Your mail, saved logins, bot sessions and files on URnetwork are deleted for good. Nobody can bring them back.",
	urAccountStorageOwnDevices: "Your mail, saved logins, bot sessions and files are on your own devices, and URnetwork has no copy. Deleting the account erases them on this device for good. Your other devices keep theirs until you erase them there, but nothing can open them any more.",
}

// A subscription that a store goes on billing.
type urAccountSubscription struct {
	Store             string `json:"store"`
	EndTime           string `json:"end_time"`
	AutoRenew         bool   `json:"auto_renew"`
	AutoRenewKnown    bool   `json:"auto_renew_known"`
	CancelAtPeriodEnd bool   `json:"cancel_at_period_end"`
	ManageUrl         string `json:"manage_url"`
}

// The stores that renew by themselves, in the order they are said. The server's store names are the stores' own.
var urAccountStores = []struct {
	names *regexp.Regexp
	name  string
	// the deletion ends it
	cancels bool
	page    string
}{
	{names: regexp.MustCompile(`apple|itunes|ios|app.?store`), name: "App Store", page: "https://apps.apple.com/account/subscriptions"},
	{names: regexp.MustCompile(`google|play|android`), name: "Google Play", cancels: true},
	{names: regexp.MustCompile(`stripe`), name: "UR Pro", cancels: true},
}

// What a person reads of the subscriptions that go on: one a store, the one that ends last.
func urAccountSubscriptionLines(subscriptions []*urAccountSubscription) []string {
	lines := []string{}
	for _, store := range urAccountStores {
		var last *urAccountSubscription
		for _, subscription := range subscriptions {
			if subscription == nil || subscription.CancelAtPeriodEnd || subscription.AutoRenewKnown && !subscription.AutoRenew ||
				!store.names.MatchString(strings.ToLower(subscription.Store)) {
				continue
			}
			// RFC 3339 in UTC, so the later text is the later time
			if last == nil || last.EndTime < subscription.EndTime {
				last = subscription
			}
		}
		if last == nil {
			continue
		}
		line := fmt.Sprintf("Your %s subscription renews.", store.name)
		if at, err := time.Parse(time.RFC3339Nano, last.EndTime); err == nil {
			line = fmt.Sprintf("Your %s subscription renews on %s.", store.name, urAdminTeamDay(at))
		}
		if store.cancels {
			lines = append(lines, line+" Deleting your account cancels this subscription, and any time left on it is lost.")
			continue
		}
		page := store.page
		if strings.HasPrefix(last.ManageUrl, "https://") {
			page = sidecar.HarnessSanitizeLine(last.ManageUrl)
		}
		lines = append(lines, line+" Deleting your account doesn't cancel this subscription. Cancel it first, or it keeps charging you: "+page)
	}
	return lines
}

const urAccountSubscriptionsUnread = "Couldn't check your subscriptions. Deleting your account doesn't cancel an App Store subscription, so if you have one, cancel it first: https://apps.apple.com/account/subscriptions"

// What goes on being billed. A Team's sign-in reads the Team's, so it says that the person's own couldn't be checked.
func readUrAccountSubscriptions(ctx context.Context, person *urPersonSignIn) []string {
	if person.memberId != nil {
		return []string{urAccountSubscriptionsUnread}
	}
	details := &struct {
		Subscriptions []*urAccountSubscription `json:"subscriptions"`
	}{}
	if err := person.send(ctx, http.MethodGet, urAccountSubscriptionsPath, nil, details); err != nil {
		return []string{urAccountSubscriptionsUnread}
	}
	return urAccountSubscriptionLines(details.Subscriptions)
}

// Where the account's own content is. Asked twice, and what is still not known is said as that.
func readUrAccountStorage(ctx context.Context, person *urPersonSignIn) urAccountStorage {
	if person.memberId != nil {
		return urAccountStorageEither
	}
	for range 2 {
		if storage, ok := readUrAccountStorageOnce(ctx, person); ok {
			return storage
		}
	}
	return urAccountStorageEither
}

func readUrAccountStorageOnce(ctx context.Context, person *urPersonSignIn) (urAccountStorage, bool) {
	service := &struct {
		Available *bool `json:"available"`
	}{}
	err := person.send(ctx, http.MethodGet, urAccountAvailabilityPath, nil, service)
	var refused *urPersonApiError
	if errors.As(err, &refused) && refused.status == http.StatusNotFound {
		// a server from before there was a sidecar
		return urAccountStorageNone, true
	}
	if err != nil || service.Available == nil {
		return urAccountStorageEither, false
	}
	usage := &struct {
		Limits *struct {
			Tier            string           `json:"tier"`
			Limits          map[string]int64 `json:"limits"`
			StoredByteCount int64            `json:"stored_byte_count"`
			StorageHosted   *bool            `json:"storage_hosted"`
		} `json:"limits"`
		StoredByteCount *int64 `json:"stored_byte_count"`
	}{}
	if err := person.send(ctx, http.MethodGet, urAccountUsagePath, nil, usage); err != nil || usage.Limits == nil || usage.StoredByteCount == nil {
		if !*service.Available {
			return urAccountStorageNone, true
		}
		return urAccountStorageEither, false
	}
	limits := usage.Limits
	stored := max(*usage.StoredByteCount, limits.StoredByteCount)
	hosted := false
	switch {
	case !*service.Available && stored == 0:
		return urAccountStorageNone, true
	case limits.StorageHosted != nil:
		hosted = *limits.StorageHosted
	case limits.Tier == "free":
	case limits.Tier == "team":
		hosted = true
	case limits.Tier == "pro":
		// a compute plan has hosted storage too, and its limit says so
		storage, ok := limits.Limits["storage"]
		hosted = !ok || storage != 0
	default:
		// a plan that this ur doesn't know
		return urAccountStorageEither, true
	}
	switch {
	case hosted:
		return urAccountStorageHosted, true
	case 0 < stored:
		return urAccountStorageEither, true
	}
	return urAccountStorageOwnDevices, true
}

// The networks that this computer's daemon hosts, none where no daemon answers.
func urNetworkIdsHere(ctx context.Context, cli *urCli) []sidecar.Id {
	status := &urStatusReply{}
	if err := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil {
		return nil
	}
	networkIds := []sidecar.Id{}
	for _, network := range status.Networks {
		networkIds = append(networkIds, network.NetworkId)
	}
	return networkIds
}

func runUrAccountDelete(ctx context.Context, cli *urCli) error {
	person, err := signInUrPerson(ctx, cli, "Sign in to delete your account.")
	if err != nil {
		return err
	}
	defer person.close(ctx, cli)
	// what isn't read can't be confirmed, so nothing is deleted without the name
	name, err := readUrAccountName(ctx, person)
	if err != nil {
		return err
	}
	person.networkName = name
	storage, subscriptions := readUrAccountStorage(ctx, person), readUrAccountSubscriptions(ctx, person)
	here := person.memberId == nil && slices.Contains(urNetworkIdsHere(ctx, cli), person.networkId)

	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	fmt.Fprint(tty, "\nThis permanently deletes your network, its data, and its earnings. This cannot be undone.\n")
	fmt.Fprint(tty, "You'll lose your sign-in, your membership in every Team and your personal network if you have one. The Teams will remain.\n")
	if words := urAccountStorageWords[storage]; words != "" {
		fmt.Fprintf(tty, "%s\nSave what you want to keep first. An exported copy stays encrypted, and nothing can open it once the account is gone.\n", words)
	}
	for _, line := range subscriptions {
		fmt.Fprintf(tty, "%s\n", line)
	}
	if here {
		work := &sidecar.SidecarUnsavedWork{}
		err := cli.callDaemon(ctx, urMethodUnsavedWork, &urUnsavedWorkParams{Network: person.networkId.String()}, false, work)
		if words := urUnsavedWorkWords(work, err); words != "" {
			fmt.Fprintf(tty, "%s\n", words)
		}
		fmt.Fprint(tty, "What this computer keeps of the network is erased too.\n")
	}
	fmt.Fprintf(tty, "Type %s to confirm, or press Enter to keep the account: ", person.name())
	typed, err := tty.readLine()
	if err != nil {
		return err
	}
	if strings.TrimSpace(typed) != name {
		cli.printf("nothing was deleted\n")
		return nil
	}
	deleted := &struct {
		Error *struct {
			Message         string      `json:"message"`
			Code            string      `json:"code"`
			TeamNetworkId   *sidecar.Id `json:"team_network_id"`
			TeamNetworkName string      `json:"team_network_name"`
		} `json:"error"`
		DeletedNetworkId *sidecar.Id `json:"deleted_network_id"`
	}{}
	if err := person.send(ctx, http.MethodPost, urAccountDeletePath, map[string]any{}, deleted); err != nil {
		var refused *urPersonApiError
		if errors.As(err, &refused) && refused.status/100 == 4 {
			return fmt.Errorf("your account was not deleted: %w", err)
		}
		return fmt.Errorf("the answer didn't come, so whether your account was deleted is not known: %w. Run ur account delete again: if nobody can sign in to it any more, it is gone. ur erase then erases what this computer keeps", err)
	}
	if refused := deleted.Error; refused != nil {
		if refused.Code == "last_team_owner" && refused.TeamNetworkId != nil {
			return fmt.Errorf("your account was not deleted. You are the last Owner of the Team %s (%s): make another member an Owner before deleting your account, or delete the Team",
				sidecar.HarnessSanitizeLine(refused.TeamNetworkName), *refused.TeamNetworkId)
		}
		return errors.New("your account was not deleted: " + sidecar.HarnessSanitizeLine(refused.Message))
	}
	cli.printf("Your account is deleted.\n")
	// its sign-ins went with it, so there is none to end
	byJwt := person.byJwt
	person.byJwt = ""
	deletedNetworkId := deleted.DeletedNetworkId
	if deletedNetworkId == nil && person.memberId == nil {
		deletedNetworkId = &person.networkId
	}
	if deletedNetworkId == nil {
		return nil
	}
	return eraseUrDeletedNetwork(ctx, cli, *deletedNetworkId, byJwt)
}

// Erases what this computer keeps of a network that the server just deleted, as the sign-in byJwt that deleted it. A
// computer that keeps nothing of it does nothing.
func eraseUrDeletedNetwork(ctx context.Context, cli *urCli, networkId sidecar.Id, byJwt string) error {
	if !slices.Contains(urNetworkIdsHere(ctx, cli), networkId) {
		return nil
	}
	params := &urEraseParams{Network: networkId.String(), DeletedNetworkId: &networkId, ByJwt: byJwt}
	if err := cli.callDaemon(ctx, urMethodErase, params, true, nil); err != nil {
		return fmt.Errorf("what this computer keeps of the network is still here: run ur erase. %w", err)
	}
	cli.printf("What this computer kept of the network is erased.\n")
	return nil
}
