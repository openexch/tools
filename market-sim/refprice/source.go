// Package refprice produces the per-market reference price that anchors all
// agent behavior. The live source emits price LEVELS and the reference price
// is the live mid; the fallback source emits log-returns, which the router
// applies to the last price. Failover is therefore jump-free, and the way
// back to the live level runs under the router's move caps.
package refprice

import "time"

// RefTick is one reference-price observation for a market.
type RefTick struct {
	Symbol    string  // sim market symbol, e.g. "BTC-USD"
	Mid       float64 // price level (live source); 0 = none
	LogReturn float64 // return on the current price (fallback source; Symbol then names the walk)
	// TakerSide/Qty hint from live trades ("BUY"/"SELL"/""), drives burst
	// intensity and taker direction bias.
	TakerSide string
	Qty       float64
	At        time.Time
}

// Source produces reference ticks for the markets it was configured with.
type Source interface {
	// Ticks is the shared output channel; closed only on Stop.
	Ticks() <-chan RefTick
	// Healthy reports whether the source is currently producing usable data.
	Healthy() bool
	Name() string
	// Start begins production (idempotent); Stop halts it.
	Start()
	Stop()
}
