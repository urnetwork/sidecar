package sidecartest

import (
	"net/http"

	"github.com/urnetwork/sidecar"
)

// The api's mail routes a device turns mail on with and reads its state by. A network's mail is off until then.
func (self *FakeApi) addMailRoutes() {
	self.mux.HandleFunc("POST /mail/enable", self.counted("POST /mail/enable", self.handleMailEnable))
	self.mux.HandleFunc("GET /mail/status", self.counted("GET /mail/status", self.handleMailStatus))
}

// POST /mail/enable: the time mail was first turned on for the token's network, in Unix milliseconds.
func (self *FakeApi) handleMailEnable(writer http.ResponseWriter, request *http.Request) {
	client, _ := self.requireClient(writer, request)
	if client == nil {
		return
	}
	enabledTime := func() int64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.mailEnabledTimes == nil {
			self.mailEnabledTimes = map[sidecar.Id]int64{}
		}
		if self.mailEnabledTimes[client.networkId] == 0 {
			self.mailEnabledTimes[client.networkId] = self.clock.Now().UnixMilli()
		}
		return self.mailEnabledTimes[client.networkId]
	}()
	fakeApiWriteJson(writer, http.StatusOK, map[string]any{"enabled_time": enabledTime})
}

// The network has mail on, as another device of it turned it on.
func (self *FakeApi) SetMailEnabled(networkId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.mailEnabledTimes == nil {
		self.mailEnabledTimes = map[sidecar.Id]int64{}
	}
	self.mailEnabledTimes[networkId] = self.clock.Now().UnixMilli()
}

// GET /mail/status: whether the token's network has mail on, with nothing full, spent or strict.
func (self *FakeApi) handleMailStatus(writer http.ResponseWriter, request *http.Request) {
	client, _ := self.requireClient(writer, request)
	if client == nil {
		return
	}
	enabled := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.mailEnabledTimes[client.networkId] != 0
	}()
	fakeApiWriteJson(writer, http.StatusOK, map[string]any{
		"enabled": enabled, "storage_full": false, "spent": false, "direct_mx": false, "strict_domains": []string{},
	})
}
