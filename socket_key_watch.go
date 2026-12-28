//go:build !ios_extension

// The device that watches for a due rotation of K_sock (§9.4; socket_key_rotate.go), beside its config follower. Every
// config writer's device that is on saves a head for a rotation still due, after a random delay, so one that was off, or
// that restarted, does what it missed; one of several does, since each plans on the head it finds. The device that made
// the removal has saved one at once. Member devices raise socket_key_overdue once no writer has for AlarmDelay, and the
// follower's status names it until a head has.

package sidecar

import (
	"time"
)

// Watches K_sock for the follower's life (the file header's watch row), from the newest base's verified head. It looks
// again at each entry, each compiled head, and the time something falls due; with nothing pending and nobody's access
// ending by itself it waits on no timer.
func (self *SidecarConfigFollower) watchSocketKey(sidecarId Id, client *ConfigClient, aclFollower *AclFollower) {
	settings := self.settings.SocketKeyRing
	if settings == nil {
		settings = DefaultSocketKeyRingSettings()
	}
	entryLanded := make(chan struct{}, 1)
	defer client.AddEntryCallback(func(entry *SidecarAuthorityEntry) {
		configSignal(entryLanded)
	})()
	// when this device saves a head for the rotation now due, zero for none
	var saveAt time.Time
	alarmedAtMs := int64(0)
	for client.ctx.Err() == nil {
		_, localChanged := aclFollower.Local()
		now := self.clock.Now()
		state := client.State()
		var rotation *socketKeyRotation
		if state != nil && state.Base() != nil {
			if _, head := aclFollower.localForState(state); head != nil {
				var err error
				rotation, err = func() (*socketKeyRotation, error) {
					client.followLock.Lock()
					defer client.followLock.Unlock()
					return client.socketKeyRotation(state, head, now, settings)
				}()
				if err != nil {
					self.log.Warningf("[config]%s whether K_sock is due to rotate is not known: %v", client.NetworkId(), err)
				}
			}
		}
		var wakeAt time.Time
		wake := func(at time.Time) {
			if now.Before(at) && (wakeAt.IsZero() || at.Before(wakeAt)) {
				wakeAt = at
			}
		}
		if rotation == nil || !rotation.verdict.Due {
			saveAt = time.Time{}
		}
		if rotation != nil {
			verdict := rotation.verdict
			alarmed := verdict.Alarm && configRowMemberDevice(state.SidecarRow(sidecarId))
			if alarmed {
				self.socketKeyOverdueMs.Store(verdict.DueAtMs)
			} else {
				self.socketKeyOverdueMs.Store(0)
			}
			if alarmed && verdict.AlarmAtMs != alarmedAtMs {
				alarmedAtMs = verdict.AlarmAtMs
				self.log.Warningf("[config]%s K_sock has been due to rotate since %d and no config writer has", client.NetworkId(), verdict.DueAtMs)
				self.sidecar.emitEvent(SidecarEvent{Kind: SidecarEventSocketKeyOverdue})
			}
			if verdict.DueAtMs != 0 {
				wake(time.UnixMilli(verdict.DueAtMs))
				wake(time.UnixMilli(verdict.AlarmAtMs))
			} else if expiryMs := state.nextSocketKeyExpiry(now.UnixMilli()); expiryMs != 0 {
				wake(time.UnixMilli(expiryMs).Add(settings.BatchDelay))
			}
			if writer := client.ConfirmedWriter(); verdict.Due && writer != nil && state.IsConfigWriter(sidecarId) &&
				configBaseMayChange(state, sidecarId, configPolicySigns) {
				if saveAt.IsZero() {
					saveAt = now.Add(time.Duration(writer.random() * float64(settings.RotateDelayMax)))
				}
				if !now.Before(saveAt) {
					if err := self.saveSocketKey(client, writer); err != nil && client.ctx.Err() == nil {
						self.log.Warningf("[config]%s the head that rotates K_sock was not saved: %v", client.NetworkId(), err)
					}
					// again only if a head compiled by then has not rotated it
					saveAt = self.clock.Now().Add(settings.RotateRetryWait)
				}
				wake(saveAt)
			}
		}
		var woken <-chan time.Time
		if !wakeAt.IsZero() {
			woken = ClockAfterAt(self.clock, wakeAt)
		}
		select {
		case <-client.ctx.Done():
		case <-entryLanded:
		case <-localChanged:
		case <-woken:
		}
	}
}

// Saves a head for the rotation, unless another writer's has carried it since.
func (self *SidecarConfigFollower) saveSocketKey(client *ConfigClient, writer *ConfigWriter) error {
	pin, err := writer.SaveBridgeBlock(client.ctx)
	if err != nil {
		return err
	}
	if pin != nil {
		self.log.Infof("[config]%s K_sock rotated in the base at %d", client.NetworkId(), pin.GetVersion())
	}
	return nil
}
