// The rules' compute exits as the device role reads them (BridgeRules.compute_exits; DESIGN-COMPUTE §16.4, §22.4's Path
// row; QD-1478): the exits the network's compute block names, which the sidecar role's own egress opens a window to
// under exits, and which the router never routes by. ParseBridgeRules holds them to the same checks as the egress's
// exits, so a compile that wrote one malformed refuses whole, as any other row does.

package device

import (
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The schemes an exit selector of the compute block takes (DESIGN-COMPUTE §16.4): tag: or sidecar:.
var bridgeComputeExitSchemes = []string{"tag:", "sidecar:"}

// Each compute exit: a selector of a scheme the block takes, each once and in order, with at least one link, each
// well formed and its target once, and none over a share link, since an exit is this network's (§17.9's isolation).
func checkBridgeRulesComputeExits(rules *bridge.BridgeRules) error {
	for i, computeExit := range rules.GetComputeExits() {
		row := fmt.Sprintf("compute_exits[%d]", i)
		exit := computeExit.GetExit()
		scheme := ""
		for _, candidate := range bridgeComputeExitSchemes {
			if strings.HasPrefix(exit, candidate) && len(candidate) < len(exit) {
				scheme = candidate
			}
		}
		switch {
		case scheme == "":
			return bridgeRulesFault(row, "an exit that is no tag: or sidecar: selector")
		case 0 < i && exit <= rules.GetComputeExits()[i-1].GetExit():
			return bridgeRulesFault(row, "exits out of order or repeated")
		case len(computeExit.GetLinks()) == 0:
			return bridgeRulesFault(row, "an exit with no link")
		}
		for j, link := range computeExit.GetLinks() {
			if 0 < len(link.GetShareId()) || 0 < len(link.GetTargetNetworkId()) {
				return bridgeRulesFault(fmt.Sprintf("%s.links[%d]", row, j), "an exit over a share link")
			}
		}
		err := checkBridgeRuleLinks(row, computeExit.GetLinks())
		if err != nil {
			return err
		}
	}
	return nil
}
