// ur team delete: a Team's Owner deletes it for everybody (QD-2014; DESIGN-UI.md D-UI-141, D-UI-177; owner decision 1430).
//
//	sign in   on the terminal, for this command alone (person_sign_in.go), and on to the Team where the account signs in
//	          to another network first
//	name      the Team's own name, as the person gave it and once more, letter by letter. There is no --yes
//	delete    POST /network/team-delete, once, with the Team, its name and the Owner's own membership as they were shown.
//	          The server checks the live role and the three again
//	erase     what this computer keeps of the Team. The other members' devices erase nothing by themselves

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The members' reads are the Owner's too, so the role is the one that the person's own list of networks says.
func readUrTeamOwner(ctx context.Context, person *urPersonSignIn) (bool, error) {
	list := &struct {
		Networks []*struct {
			NetworkId sidecar.Id `json:"network_id"`
			Role      string     `json:"role"`
			Tier      string     `json:"tier"`
		} `json:"networks"`
	}{}
	if err := person.send(ctx, http.MethodGet, "/account/networks", nil, list); err != nil {
		return false, err
	}
	for _, network := range list.Networks {
		if network != nil && network.NetworkId == person.networkId {
			return network.Role == "owner", nil
		}
	}
	return false, nil
}

func runUrTeamDelete(ctx context.Context, cli *urCli, name string) error {
	person, err := signInUrPerson(ctx, cli, "Sign in to delete a Team that you own.")
	if err != nil {
		return err
	}
	defer person.close(ctx, cli)
	if err := person.goTo(ctx, cli, name); err != nil {
		return err
	}
	if person.memberId == nil {
		return fmt.Errorf("%s is no Team, so nothing was deleted. ur account delete deletes your own account", person.name())
	}
	owner, err := readUrTeamOwner(ctx, person)
	if err != nil {
		return err
	}
	if !owner {
		return fmt.Errorf("only an Owner can delete %s. ur team leave ends your own place in it", person.name())
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	fmt.Fprintf(tty, "\nDeleting %s removes its data and ends access for every member. Everyone keeps their own account.\nThis cannot be undone.\n", person.name())
	if slices.Contains(urNetworkIdsHere(ctx, cli), person.networkId) {
		work := &sidecar.SidecarUnsavedWork{}
		err := cli.callDaemon(ctx, urMethodUnsavedWork, &urUnsavedWorkParams{Network: person.networkId.String()}, false, work)
		if words := urUnsavedWorkWords(work, err); words != "" {
			fmt.Fprintf(tty, "%s\n", words)
		}
		fmt.Fprint(tty, "What this computer keeps of the Team is erased too.\n")
	}
	fmt.Fprintf(tty, "Type %s to confirm, or press Enter to keep the Team: ", person.name())
	typed, err := tty.readLine()
	if err != nil {
		return err
	}
	if person.networkName == "" || strings.TrimSpace(typed) != person.networkName {
		cli.printf("nothing was deleted\n")
		return nil
	}
	deleted := &struct {
		Error            *urPersonRefusal `json:"error"`
		DeletedNetworkId *sidecar.Id      `json:"deleted_network_id"`
	}{}
	if err := person.send(ctx, http.MethodPost, "/network/team-delete",
		map[string]any{"network_id": person.networkId, "network_name": person.networkName, "member_id": *person.memberId}, deleted); err != nil {
		var refused *urPersonApiError
		if errors.As(err, &refused) && refused.status/100 == 4 {
			return fmt.Errorf("the Team was not deleted: %w", err)
		}
		return fmt.Errorf("the answer didn't come, so whether the Team was deleted is not known: %w. Run ur team delete %s again: if your account has no such network any more, it is gone. ur erase then erases what this computer keeps", err, person.name())
	}
	if deleted.Error != nil {
		return errors.New("the Team was not deleted: " + deleted.Error.line())
	}
	if deleted.DeletedNetworkId == nil || *deleted.DeletedNetworkId != person.networkId {
		return errors.New("the server didn't say that the Team was deleted. Look at ur status before you run this again")
	}
	cli.printf("The Team %s is deleted.\n", person.name())
	// its sign-ins went with it, so there is none to end
	byJwt := person.byJwt
	person.byJwt = ""
	return eraseUrDeletedNetwork(ctx, cli, person.networkId, byJwt)
}
