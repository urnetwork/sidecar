// The skills of the daemon's networks (DESIGN-COMPUTE §60.4): one copy of the library on this computer, which every network
// searches with the person's own skills there. The methods are the root's skill_library_daemon.go.

package cli

import (
	"context"
	"path/filepath"
	"sync"

	"github.com/urnetwork/connect/releasesig"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/skillhub"
	"github.com/urnetwork/sidecar/skillpack"
)

const urSkillsDirectory = "skills"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urSkillsMethods)
}

// The computer's one host, made with its first network.
type urSkillsHost struct {
	stateLock sync.Mutex
	host      *skillhub.Host
}

// Gives running the computer's skills. ctx is the daemon's own, since the library outlives any one network here.
func (self *urSkillsHost) start(ctx context.Context, running *sidecar.Sidecar, stateDirectory string, log sidecar.Logger) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	skills, err := running.Skills()
	if err == nil && self.host == nil {
		var apiUrl string
		if apiUrl, _, err = skills.Api(); err == nil {
			self.host, err = skillhub.NewHost(ctx, &skillhub.HostArgs{
				Directory: filepath.Join(stateDirectory, urSkillsDirectory), Kind: skillpack.KindFull, Keys: releasesig.ReleaseKeys,
				ApiUrl: apiUrl, Clock: sidecar.RealClock{}, Log: log,
			})
		}
	}
	if err == nil {
		err = self.host.Attach(skills)
	}
	if err != nil {
		log.Warningf("[ur]a network finds no skills here: %s", err)
	}
}

func urSkillsMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	return sidecar.DaemonSkillsMethods(&sidecar.DaemonSkillsBackends{
		AncestorRun: urAncestorRun(network),
	})
}
