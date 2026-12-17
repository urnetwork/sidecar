// ur mail place (§15.4's paired mail; D-MAIL-19, D-MAIL-22; STORAGE-814.md T60): where this device's mail is on a
// Community network, which the daemon's mail.place method answers from MailClient.Place.
//
//	ur mail place [--network=<net>]   local: this device's own store holds the mail. remote: the mail is on the
//	                                  receiver this device is paired with, read through it, with "offline since"
//	                                  while it is away. on_receiver: the mail is on the receiver, which this device
//	                                  is not paired with: `ur pair add` with it, or a store indexer, lets it read
//	                                  the mail; with no receiver listed, "another of your devices, offline"
//
// The receiver is named by a short sidecar id, since the CLI has no api session to resolve its client id to a name
// (STORAGE-814.md section 7's reading; the apps resolve it). The command and its flag are this file's, as cli/UI.md
// records the mail commands' (plan-CORE-cli-ui-missing). mail.place is a plain read: it signs and changes nothing.

package main

import (
	"context"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
)

// The control method ur mail place calls.
const urMethodMailPlace = "mail.place"

// The characters of a sidecar id the CLI shows for a receiver.
const urMailPlaceShortIdLength = 8

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailPlaceMethods)
}

// A MailClient that says where its mail is: *sidecar.MailClient is one.
type urMailPlacer interface {
	Place(ctx context.Context) (*sidecar.MailPlace, error)
}

// mail.place over target, where it hosts Sidecars.
func urMailPlaceMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	mail, ok := target.(urMailTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name: urMethodMailPlace,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urNetworkParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			client, err := mail.mailClient(params.Network)
			if err != nil {
				return nil, err
			}
			placer, ok := client.(urMailPlacer)
			if !ok {
				return &sidecar.MailPlace{Kind: sidecar.MailPlaceLocal, Online: true}, nil
			}
			return placer.Place(ctx)
		},
	}}
}

// ur mail place: the place as a person reads it.
func runUrMailPlace(ctx context.Context, cli *urCli, network string) error {
	place := &sidecar.MailPlace{}
	if err := cli.callDaemon(ctx, urMethodMailPlace, &urNetworkParams{Network: network}, false, place); err != nil {
		return err
	}
	cli.printf("%s\n", formatUrMailPlace(place))
	return nil
}

// The receiver's short id, or "another of your devices" with none.
func urMailPlaceReceiverName(receiver *sidecar.MailPlaceReceiver) string {
	if receiver == nil || receiver.SidecarId == (sidecar.Id{}) {
		return "another of your devices"
	}
	if receiver.Name != "" {
		return receiver.Name
	}
	id := receiver.SidecarId.String()
	if urMailPlaceShortIdLength < len(id) {
		id = id[:urMailPlaceShortIdLength]
	}
	return "device " + id
}

// One line for place.
func formatUrMailPlace(place *sidecar.MailPlace) string {
	switch place.Kind {
	case sidecar.MailPlaceRemote:
		line := fmt.Sprintf("mail is on %s, read through it: this device is paired with it", urMailPlaceReceiverName(place.Receiver))
		if !place.Online {
			line = fmt.Sprintf("mail is on %s, offline", urMailPlaceReceiverName(place.Receiver))
			if !place.OfflineSince.IsZero() {
				line += " since " + place.OfflineSince.Local().Format(time.DateTime)
			}
			line += ": this device shows what it read and sends nothing until it is back"
		}
		return line
	case sidecar.MailPlaceOnReceiver:
		if place.Receiver == nil {
			return "mail is on another of your devices, offline: pair this device with it (ur pair add) or set up a store indexer"
		}
		return fmt.Sprintf("mail is on %s: pair this device with it (ur pair add) or set up a store indexer", urMailPlaceReceiverName(place.Receiver))
	}
	return "mail is on this device's own store"
}
