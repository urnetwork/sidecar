//go:build !ios_extension

// Which share the device that took it may renew with nobody at it, and until when (§17.9; decisions 1434, 1438). A renewal
// goes on with what a person said yes to and nothing else, so each of these must hold on the newest log and at the server
// at that moment, and any doubt renews nothing:
//
//	this network   its aliases for the share are in force, all filed by this device, whose member is still an admin; the
//	               device was not removed
//	the share      the server's row is the one accepted: the same two networks, the same target and alias tables by hash
//	               and version, neither side ended it, and it is not paused
//	the other      its admin turned the share on for one of its hosts at least, for a time that is not over. The renewed
//	network        cert ends with that time: the 1 hour, 1, 7 or 30 days run from that person's yes
//
// What it refuses, the share's list says (bridge_share_list.go): "Ends <date> unless <device> comes online" from 3 days
// before the signer's end, then paused.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"
)

// The share does not stand as this device's person took it, or not now: nothing is renewed.
var ErrBridgeShareNotRenewable = errors.New("the share is not renewed")

// Whether the share may be renewed now, and when it ends in ms since the epoch, 0 for no end known. ErrBridgeShareNotRenewable
// says why not.
func (self *BridgeFiler) shareRenewable(ctx context.Context, shareId Id) (int64, error) {
	refused := func(why string) (int64, error) {
		return 0, fmt.Errorf("%w: %s", ErrBridgeShareNotRenewable, why)
	}
	view, err := self.view(ctx)
	if err != nil {
		return 0, err
	}
	held := bridgeShareAliasesHeld(view.ledger, shareId)
	if len(held) == 0 {
		return refused("this network ended it")
	}
	record := &bridgeShareTakenRecord{}
	if found, err := self.loadRecord(bridgeShareTakenRecordName(shareId), record); err != nil {
		return 0, err
	} else if !found || record.ShareId != shareId || len(record.TargetTableSha256) == 0 || len(record.AliasTableSha256) == 0 {
		return refused("this device did not take it")
	}
	hosts := map[Id]bool{}
	for _, alias := range held {
		if alias.Signer != view.self || !bytes.Equal(alias.Body.GetSharingNetworkId(), record.SharingNetworkId.Bytes()) {
			return refused("this device did not take it")
		}
		if host, err := IdFromBytes(alias.Body.GetHost()); err == nil {
			hosts[host] = true
		}
	}
	if _, gone := BridgeShareHolderRemoved(view.state, view.self); gone {
		return refused("this device is removed, or its person is no admin")
	}
	api, err := self.shareApi()
	if err != nil {
		return 0, err
	}
	row, err := api.GetBridgeShare(ctx, shareId)
	if bridgeShareGone(err) {
		return refused("the other network ended it")
	} else if err != nil {
		return 0, err
	}
	if row.ShareId != shareId || row.SharingNetworkId != record.SharingNetworkId || row.AcceptingNetworkId != view.state.NetworkId() ||
		row.AcceptStatus != BridgeShareAcceptStatusActive || row.TargetTableVersion != record.TargetTableVersion || row.AliasTableVersion != record.AliasTableVersion ||
		!bytes.Equal(BridgeShareTableSha256(row.TargetTable), record.TargetTableSha256) || !bytes.Equal(BridgeShareTableSha256(row.AliasTable), record.AliasTableSha256) {
		return refused("the server's row is not the share that was accepted")
	}
	listing, err := api.ListBridgeShares(ctx)
	if err != nil {
		return 0, err
	}
	for _, listed := range listing.Shares {
		if listed.ShareId != shareId {
			continue
		}
		if listed.Paused != BridgeSharePauseNone {
			return refused("it is paused: " + string(listed.Paused))
		}
		// by its own signed word, never the server's
		given, err := bridgeShareGiven(view, listed, record.SharingNetworkId, self.clock.Now())
		if err != nil {
			return refused(err.Error())
		}
		endsMs := int64(0)
		for host, hostEndsMs := range given {
			if hosts[host] {
				// the longest of the hosts', none of which outlasts its own grant, whatever the cert says
				endsMs = max(endsMs, hostEndsMs)
			}
		}
		if endsMs == 0 {
			return refused("the other network has not turned it on, or its time is over")
		}
		return endsMs, nil
	}
	return refused("the server lists it no more")
}

// The renewer of this filer's shares: over its keyring, the newest log client reads, and the writer that can publish a
// renewal alone. ErrBridgeFileRefused for a filer that takes no share.
func (self *BridgeFiler) shareRenewer(client *ConfigClient) (*BridgeShareSignerRenewer, error) {
	if self.args.Share == nil || self.args.Share.Keys == nil {
		return nil, fmt.Errorf("%w: this device holds no share keyring", ErrBridgeFileRefused)
	}
	return NewBridgeShareSignerRenewer(&BridgeShareSignerRenewerArgs{
		Keyring: self.args.Share.Keys, Config: self.args.Config, Heads: self.args.Heads,
		Writer: func() BridgeShareSignerWriter {
			if writer := client.ConfirmedWriter(); writer != nil {
				return writer
			}
			return nil
		},
		CatchUp: client.CatchUp, Renewable: self.shareRenewable, Generation: self.shareGeneration,
		Clock: self.clock, Log: self.log,
	})
}

// Renews the shares this device took while client follows the network's log, and says of each share what the log does: at
// the start, each hour, at each entry of the log, which a new generation, a turned on share or its end comes with, and
// once taken's channel says that this device got a newer key of the config repo, which it writes a signer's file under.
// A pass that left a due signer unwritten is followed by another after RenewRetryInterval, each further one after twice
// as long up to RenewRetryMaxInterval: a removed device holds the old signer until one lands. A pass costs a look into
// this device's own store and state where the network has none.
func (self *Sidecar) runShareRenewals(client *ConfigClient, taken func() <-chan struct{}) {
	clock, settings := self.settings.ClockOrReal(), DefaultBridgeShareSignerSettings()
	retryInterval := time.Duration(0)
	landed := make(chan struct{}, 1)
	remove := client.AddEntryCallback(func(entry *SidecarAuthorityEntry) { configSignal(landed) })
	defer remove()
	hourly := true
	for client.ctx.Err() == nil {
		// before the pass, so a key taken while it runs is not missed
		keyTaken := taken()
		interval := settings.RenewInterval
		if waiting, err := self.keepShares(client, hourly); err != nil && client.ctx.Err() == nil {
			self.log.Warningf("[bridge]what this network says of its shares was not brought up to date: %s", err)
		} else if waiting {
			interval = min(interval, bridgeShareEndingInterval)
		}
		hourly = false
		if err := self.renewShares(client); err == nil {
			retryInterval = 0
		} else if client.ctx.Err() == nil {
			self.log.Warningf("[bridge]a share was not renewed: %s", err)
			retryInterval = min(max(2*retryInterval, settings.RenewRetryInterval), settings.RenewRetryMaxInterval)
			interval = min(interval, retryInterval)
		}
		if client.ctx.Err() != nil {
			return
		}
		select {
		case <-client.ctx.Done():
			return
		case <-landed:
			// entries come in runs, and one pass serves the run
			select {
			case <-client.ctx.Done():
				return
			case <-clock.After(bridgeShareRenewSettle):
			}
			select {
			case <-landed:
			default:
			}
		case <-keyTaken:
		case <-clock.After(interval):
			hourly = true
		}
	}
}

// One pass over what this network says of its shares: the ends that waited for the storage's device, then each side's
// statement (bridge_share_ending.go, bridge_share_statement.go). Answers whether an end still waits. Nothing before the
// network's config stands here.
func (self *Sidecar) keepShares(client *ConfigClient, whole bool) (bool, error) {
	filer, err := self.NetworkShares()
	if err != nil {
		if errors.Is(err, ErrBridgeFileNoState) || errors.Is(err, ErrSidecarNoIdentity) {
			return false, nil
		}
		return false, err
	}
	waiting, endErr := filer.finishShareEnds(client.ctx)
	return waiting, errors.Join(endErr, filer.stateShares(client.ctx, whole))
}

// How long a pass waits after an entry of the log for those that follow it.
const bridgeShareRenewSettle = 5 * time.Second

// One pass over the shares this device took. Nothing before the network's config stands here.
func (self *Sidecar) renewShares(client *ConfigClient) error {
	shareArgs, err := self.BridgeShareFilerArgs()
	if err != nil {
		return err
	}
	if shareIds, err := shareArgs.Keys.Shares(client.ctx); err != nil || len(shareIds) == 0 {
		return err
	}
	filer, err := self.NetworkShares()
	if err != nil {
		if errors.Is(err, ErrBridgeFileNoState) || errors.Is(err, ErrSidecarNoIdentity) {
			return nil
		}
		return err
	}
	renewer, err := filer.shareRenewer(client)
	if err != nil {
		return err
	}
	_, err = renewer.RenewAll(client.ctx)
	return err
}
