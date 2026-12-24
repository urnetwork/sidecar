//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"testing"
	"time"
)

// An answer counts for the view and the link that it was asked with. Once the view is closed, or the link is another one, it
// is dropped.
func TestHarnessRemoteAnswerOfAnotherLinkIsDropped(t *testing.T) {
	for name, move := range map[string]func(self *testHarnessReconnect, owner *HarnessManagement, end func()){
		"the link broke": func(self *testHarnessReconnect, owner *HarnessManagement, end func()) {
			self.host.lock.Lock()
			link := self.host.link
			self.host.lock.Unlock()
			link.Close()
			for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(time.Millisecond) {
				self.host.lock.Lock()
				isReplaced := self.host.link != nil && self.host.link != link
				self.host.lock.Unlock()
				if isReplaced {
					return
				}
				if time.Now().After(deadline) {
					self.t.Fatal("no other link")
				}
			}
		},
		"the view ended": func(self *testHarnessReconnect, owner *HarnessManagement, end func()) { end() },
		"the device was left": func(self *testHarnessReconnect, owner *HarnessManagement, end func()) {
			self.host.lock.Lock()
			defer self.host.lock.Unlock()
			self.host.shutdownWithLock()
		},
	} {
		t.Run(name, func(t *testing.T) {
			self := newTestHarnessReconnect(t, 16)
			for range cap(self.goOn) {
				self.goOn <- struct{}{}
			}
			calm := self.agent("calm")
			life, end := context.WithCancel(t.Context())
			defer end()
			owner, err := self.host.acquire(life)
			if err != nil {
				t.Fatal(err)
			}
			defer owner.Close()
			if err := owner.Watch(life, &HarnessWatchOptions{Agents: []string{calm.id.String()}}, func(*HarnessEvent) {}); err != nil {
				t.Fatal(err)
			}
			isAsked := false
			err = owner.ask(t.Context(), time.Minute, func(context.Context, *HarnessRemoteSession) error {
				isAsked = true
				move(self, owner, end)
				return nil
			})
			if !isAsked || err == nil {
				t.Errorf("asked %t, and the answer counted: %v", isAsked, err)
			}
		})
	}
}
