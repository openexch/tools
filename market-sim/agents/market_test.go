package agents

import (
	"testing"

	"github.com/openexch/tools/market-sim/oms"
)

func TestQuoteStep(t *testing.T) {
	for _, c := range []struct{ price, tick, want string }{
		{"45339", "0.01", "6.80"},
		{"45400", "0.01", "6.80"}, // the grid stays through small moves
		{"3600", "0.01", "0.54"},
		{"150", "0.01", "0.02"},
		{"2", "0.0001", "0.0003"},
		{"0.2", "0.00001", "0.00003"},
		{"0.002", "0.00001", "0.00001"}, // never below one tick
	} {
		p := MarketParams{Tick: oms.MustMoney(c.tick)}
		if got := p.quoteStep(oms.MustMoney(c.price)); got != oms.MustMoney(c.want) {
			t.Errorf("step at %s: %s, want %s", c.price, got, c.want)
		}
	}
}

// Rungs are counted from the reference price on both sides, rounded.
func TestDepthStepsFrom(t *testing.T) {
	center, step := oms.MustMoney("45339"), oms.MustMoney("6.80")
	buy, sell := &Depth{Side: "BUY"}, &Depth{Side: "SELL"}
	below := center - 5*step + oms.MustMoney("1")
	if got := buy.stepsFrom(center, below, step); got != 5 {
		t.Errorf("buy rung %d", got)
	}
	if got := sell.stepsFrom(center, below, step); got != -5 {
		t.Errorf("sell rung %d", got)
	}
}
