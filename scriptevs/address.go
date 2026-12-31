package scriptevs

import (
	"context"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar"
)

const urlScheme = "ur://"

// The name under /evs that a word names, and its network by the address, "" for none. ok is false for a word that names no
// file of a network.
func EvsPath(word string) (name string, network string, ok bool) {
	address, isUrl := strings.CutPrefix(word, urlScheme)
	if !isUrl {
		return word, "", word == "/evs" || strings.HasPrefix(word, "/evs/")
	}
	network, inner, _ := strings.Cut(address, "/")
	if inner = strings.TrimSuffix(inner, "/"); inner == "" {
		return "/evs", network, network != ""
	}
	return repoPath(inner), network, true
}

// A repository and a path below it, as they stand in an address, under /evs.
func repoPath(inner string) string {
	repo, rest, _ := strings.Cut(inner, "/")
	if repoId, err := sidecar.ParseToolId(repo); err == nil {
		repo = "id:" + repoId.String()
	}
	return strings.TrimSuffix("/evs/"+repo+"/"+rest, "/")
}

// The name under /evs of an address in this network: ur://<network>/<repository>/..., or without the network.
func (self *Evs) AddressName(ctx context.Context, address string) (string, error) {
	name, network, ok := EvsPath(address)
	if !ok {
		return "", fmt.Errorf("it names no file. An address is ur://<network>/<repository>/<file>")
	}
	repos, err := self.named(ctx)
	if err != nil {
		return "", err
	}
	own := self.Network
	for _, repo := range repos {
		label, _, _ := strings.Cut(strings.TrimPrefix(repo.Url, urlScheme), "/")
		if strings.EqualFold(label, network) {
			return name, nil
		}
		if own == "" {
			own = label
		}
	}
	if strings.EqualFold(self.Network, network) {
		return name, nil
	}
	if self.Named(ctx, network) != nil {
		// without its network
		return repoPath(strings.TrimPrefix(address, urlScheme)), nil
	}
	return "", fmt.Errorf("the files here are those of the network %s, and %s is neither that nor one of its repositories", own, network)
}
