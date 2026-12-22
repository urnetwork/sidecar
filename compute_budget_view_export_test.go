//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The views over cards a test names, with no agents repo behind them.
func (self *Sidecar) ComputeBudgetViewsForTest(cards []*AgentCardView) ([]*ComputeBudgetView, error) {
	return self.computeBudgetViews(cards)
}
