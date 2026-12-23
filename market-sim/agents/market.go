// Package agents implements the trading population: makers quote ladders
// around the reference anchor, takers cross the observed spread. All flow
// goes through the real gateway and core path (risk, balances, holds) at human-watchable
// rates under a token-bucket governor.
package agents

import (
	"math"
	"sync"
	"time"

	"github.com/openexch/tools/market-sim/feed"
	"github.com/openexch/tools/market-sim/oms"
	"github.com/openexch/tools/market-sim/refprice"

	"github.com/openexch/tools/market-sim/logline"
)

// MarketParams is the per-market slice of config the agents need (mirrors
// the engine's MarketConfig constraints; see main config.go).
type MarketParams struct {
	ID     int
	Symbol string
	Tick   oms.Money
	Lot    oms.Money // also the smallest order
	// MaxQuantity is the engine's largest order; MaxQty is the agents' own cap.
	MaxQuantity oms.Money
	BandLo      oms.Money
	BandHi      oms.Money
	MinQty      float64
	MaxQty      float64
	// BaseFloat is the per-bot base-asset funding target (inventory pivot).
	BaseFloat float64
	// BaseAssetID for balance lookups during reconcile.
	BaseAssetID int
}

// Env bundles the shared dependencies an agent steps against.
type Env struct {
	Client   *oms.Client
	Router   Prices
	Feed     Books
	Governor *Governor
	Stats    *Stats
	Health   *MarketHealth
	Now      func() time.Time // the agents' clock; nil = time.Now
}

// Prices is where the agents read a market's reference price (refprice.Router).
type Prices interface {
	Snapshot(symbol string) (refprice.MarketState, bool)
}

// Books is where the agents read the exchange's book (feed.Client).
type Books interface {
	View(marketID int) feed.BookView
}

func (e Env) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// MarketHealth is per-market shared backoff state. When the core answers
// CIRCUIT_BREAKER or GATE_CLOSED (order entry closed) the whole market's agents pause new
// flow (cancels keep working) and never auto-reset the breaker: that is an
// admin action.
type MarketHealth struct {
	Symbol string

	mu          sync.Mutex
	pausedUntil time.Time
	reason      string
	manual      bool // operator pause via /control (indefinite)
}

// SetManualPause suspends/resumes flow by operator request (/control).
func (h *MarketHealth) SetManualPause(paused bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.manual = paused
}

// PauseFor pauses new order flow on this market.
func (h *MarketHealth) PauseFor(d time.Duration, reason string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	until := time.Now().Add(d)
	if until.After(h.pausedUntil) {
		h.pausedUntil = until
		h.reason = reason
		logline.Warnf("[health %s] pausing new flow for %s: %s", h.Symbol, d, reason)
	}
}

// Paused reports whether new order flow is currently suspended.
func (h *MarketHealth) Paused() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.manual || time.Now().Before(h.pausedUntil)
}

// handleReject applies shared backoff policy for a rejected order and counts
// it. Returns true when the reject also pauses the market.
func (e Env) handleReject(reason string) bool {
	e.Stats.Reject(reason)
	switch reason {
	case "CIRCUIT_BREAKER", "GATE_CLOSED":
		if e.Health != nil {
			e.Health.PauseFor(30*time.Second, reason)
		}
		return true
	}
	return false
}

// anchorPrice converts the router's float anchor to an engine-legal price.
func (p MarketParams) legalPrice(f float64) oms.Money {
	return oms.MoneyFromFloat(f).RoundToTick(p.Tick).Clamp(p.BandLo, p.BandHi)
}

// quoteStepBps is the distance between two neighbouring quote prices.
const quoteStepBps = 1.5

// quoteStep is the spacing of the agents' prices around ref: about
// quoteStepBps of it, a whole number of ticks and at least one. It keeps two
// significant digits, so small moves of ref do not change the grid.
func (p MarketParams) quoteStep(ref oms.Money) oms.Money {
	n := int64(math.Round(ref.Float() * quoteStepBps / 10_000 / p.Tick.Float()))
	digit := int64(1)
	for n/digit >= 100 {
		digit *= 10
	}
	n = (n + digit/2) / digit * digit
	if n < 1 {
		n = 1
	}
	return oms.Money(n) * p.Tick
}

// quoteCenter is the reference price on the quote grid, and the grid's step.
func (p MarketParams) quoteCenter(anchor float64) (center, step oms.Money) {
	ref := p.legalPrice(anchor)
	step = p.quoteStep(ref)
	return ref.RoundToTick(step).Clamp(p.BandLo, p.BandHi), step
}

// offsetSteps shifts a price by n quote steps (n may be negative), staying in band.
func (p MarketParams) offsetSteps(m oms.Money, n int, step oms.Money) oms.Money {
	return (m + oms.Money(n)*step).Clamp(p.BandLo, p.BandHi)
}

// quantity is q as an order quantity the engine accepts.
func (p MarketParams) quantity(q float64) oms.Money {
	return oms.QuantityFromFloat(q, p.Lot, p.MaxQuantity)
}

// paused reports whether the market takes no new orders: a breaker or operator
// pause, or a live price outside the band margin.
func (e Env) paused(symbol string) bool {
	if e.Health != nil && e.Health.Paused() {
		return true
	}
	state, ok := e.Router.Snapshot(symbol)
	return !ok || state.OutOfBand
}
