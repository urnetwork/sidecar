//go:build linux && ur_enclave

package cli

import (
	"context"
	"net/http"
	"sync"

	"github.com/urnetwork/sidecar"
)

// The person's assistants outside URnetwork through their cloud computer (owner decision 1613): the same server as on a
// computer of their own, with the enclave's own tools, which reach what this computer reaches. Each request of an assistant
// that was let in counts as use, so the computer isn't stopped as idle in the middle of its work. Nothing here starts one.
type urEnclaveAssistantTools struct {
	sidecar.AssistantTools
	mark func()
}

// See sidecar.AssistantTools.
func (self *urEnclaveAssistantTools) ServeAssistant(w http.ResponseWriter, r *http.Request, access *sidecar.AssistantAccess) {
	self.mark()
	defer self.mark()
	self.AssistantTools.ServeAssistant(w, r, access)
}

// Starts the server; the answer ends it, also when it is called again. One that doesn't start leaves the enclave otherwise
// as it was, and the person's devices say that this computer can't serve.
func startUrEnclaveAssistants(ctx context.Context, running *sidecar.Sidecar, tools sidecar.AssistantTools, mark func(), log sidecar.Logger) func() {
	remove, err := running.ServeCloudAssistants(ctx, &urEnclaveAssistantTools{AssistantTools: tools, mark: mark})
	if err != nil {
		if log != nil {
			log.Warningf("[enclave]starting the server of outside assistants: %s", err)
		}
		return func() {}
	}
	return sync.OnceFunc(remove)
}
