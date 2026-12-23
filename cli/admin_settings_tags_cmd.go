// ur admin settings --feature=implicit_tag_owners (DESIGN §7.9, §8.8; QD-1754, QD-1801). The feature lets an Owner's or
// Admin's device admit a tagged device directly in a network that keeps no policy document, and it turns on only for a
// tag inventory one of them has reviewed:
//
//	review     admin.settings.tags reads the tags at the config head this device last verified
//	           (sidecar.PreviewImplicitTagInventory) and signs nothing; a device that is no Owner's or Admin's is refused
//	question   the command prints each tag the list would hold and each it leaves to its own authorizer, then asks on
//	           /dev/tty. The seal is for those tags alone, so it asks again where the feature is on, as after a policy
//	           document changed them
//	activate   admin.settings.tags.activate, a Confirm method, names that review (sidecar.ActivateImplicitTagOwners),
//	           so a head that moved after the person read it is refused and nothing is signed. The daemon refuses a
//	           caller with a harness process among its ancestors, and no MCP tool reaches either method

package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
)

// The control methods of the tag inventory's review.
const (
	urMethodAdminSettingsTags         = "admin.settings.tags"
	urMethodAdminSettingsTagsActivate = "admin.settings.tags.activate"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		return urAdminSettingsTagsMethods(target, defaultUrAdminSettingsTagsSettings())
	})
}

type urAdminSettingsTagsSettings struct {
	// How long a call asks again while the daemon has no verified head to read, as while it follows its config, and
	// how often.
	ReviewTimeout time.Duration
	ReviewRetry   time.Duration
}

func defaultUrAdminSettingsTagsSettings() *urAdminSettingsTagsSettings {
	return &urAdminSettingsTagsSettings{ReviewTimeout: 5 * time.Second, ReviewRetry: 100 * time.Millisecond}
}

// The review methods over target's networks, when it hosts them.
func urAdminSettingsTagsMethods(target urDaemonTarget, settings *urAdminSettingsTagsSettings) []*sidecar.DaemonMethod {
	if network, ok := target.(*urDaemonNetwork); !ok || network.daemon == nil {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodAdminSettingsTags,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urAdminSettingsParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				networkId, err := urAdminSettingsTagsNetwork(call)
				if err != nil {
					return nil, err
				}
				return awaitUrAdminSettingsTags(ctx, settings, func(ctx context.Context) (*sidecar.ImplicitTagInventoryPreview, error) {
					return call.Sidecar.PreviewImplicitTagInventory(ctx, networkId)
				})
			},
		},
		{
			Name:    urMethodAdminSettingsTagsActivate,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urAdminSettingsParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				networkId, err := urAdminSettingsTagsNetwork(call)
				if err != nil {
					return nil, err
				}
				harnessAncestor := call.Sidecar.HarnessAncestor(ctx, urCallPid(call))
				return awaitUrAdminSettingsTags(ctx, settings, func(ctx context.Context) (*sidecar.ImplicitTagInventoryPreview, error) {
					// a person confirmed it on /dev/tty, which the Confirm method holds the call to
					return call.Sidecar.ActivateImplicitTagOwners(ctx, &sidecar.ImplicitTagActivationArgs{
						NetworkId: networkId, ReviewSha256: params.ReviewSha256, Confirmed: true, HarnessAncestor: harnessAncestor,
					})
				})
			},
		},
	}
}

// The network of the call's sidecar.
func urAdminSettingsTagsNetwork(call *sidecar.DaemonCall) (sidecar.Id, error) {
	identity := call.Sidecar.Identity()
	if identity == nil {
		return sidecar.Id{}, sidecar.ErrSidecarNoIdentity
	}
	return identity.NetworkId, nil
}

// read's answer, asked again while the daemon has no verified config head to read. Asking an activation again is safe: it
// names the review of one head, and one that has moved since, by this activation too, is refused as stale. Every other
// refusal stands.
func awaitUrAdminSettingsTags(ctx context.Context, settings *urAdminSettingsTagsSettings,
	read func(ctx context.Context) (*sidecar.ImplicitTagInventoryPreview, error),
) (*sidecar.ImplicitTagInventoryPreview, error) {
	// the bound is on asking again, never on an activation under way
	expired := time.NewTimer(settings.ReviewTimeout)
	defer expired.Stop()
	retry := time.NewTicker(settings.ReviewRetry)
	defer retry.Stop()
	for {
		review, err := read(ctx)
		if !errors.Is(err, sidecar.ErrConfigHeadUnavailable) {
			return review, err
		}
		select {
		case <-retry.C:
		case <-expired.C:
			return nil, err
		case <-ctx.Done():
			return nil, err
		}
	}
}

// The inventory as a person reviews it.
func printUrAdminSettingsTags(cli *urCli, review *sidecar.ImplicitTagInventoryPreview) {
	list := func(entries []sidecar.ImplicitTagInventoryEntry) {
		for _, entry := range entries {
			cli.printf("  tag:%s %s\n", entry.Name, entry.AtomId)
		}
	}
	cli.printf("the network's tags at config version %d:\n", review.ConfigVersion)
	list(review.Direct)
	if 0 < len(review.Reserved) {
		cli.printf("tags this leaves to their own authorizers:\n")
		list(review.Reserved)
	}
	if review.Dormant {
		cli.printf("this network keeps a policy document, whose tagOwners decide: the list does nothing while it stands\n")
	}
}

// Shows the tag inventory and, on a yes to it on /dev/tty, activates exactly what was shown.
func runUrAdminSettingsTags(ctx context.Context, cli *urCli, network string, status *sidecar.AuthFeatureStatus) error {
	if !status.Implemented || !status.SupportKnown || !status.Supported {
		return fmt.Errorf("%s stays as it is: %s; nothing was signed", status.Name, urAdminSettingsFeatureNote(status))
	}
	review := &sidecar.ImplicitTagInventoryPreview{}
	if err := cli.callDaemon(ctx, urMethodAdminSettingsTags, &urAdminSettingsParams{Network: network}, false, review); err != nil {
		return err
	}
	printUrAdminSettingsTags(cli, review)
	if len(review.Direct) == 0 {
		return errors.New("no tag here would be on the list: nothing was signed")
	}
	question := "Let one Owner's or Admin's device admit a device with the tags above by itself? " +
		"This holds for exactly these tags, and no command turns it off."
	if pausing := urAdminSettingsPausing(status); !status.On && pausing != "" {
		question += " Of its sidecars, " + pausing + "."
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		return errors.New("not confirmed: nothing was signed")
	}
	filed := &sidecar.ImplicitTagInventoryPreview{}
	params := &urAdminSettingsParams{Network: network, ReviewSha256: review.ReviewSha256}
	if err := cli.callDaemon(ctx, urMethodAdminSettingsTagsActivate, params, true, filed); err != nil {
		return err
	}
	cli.printf("%s is filed for the tags above, on from the base that names the head\n", status.Name)
	return nil
}
