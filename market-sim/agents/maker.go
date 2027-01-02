package agents

import (
	"context"
	"log"
	"math/rand"
	"time"

	"github.com/openexch/tools/market-sim/dist"
	"github.com/openexch/tools/market-sim/logline"
	"github.com/openexch/tools/market-sim/oms"
)

// Maker quotes a small ladder on both sides of the anchor and keeps it
// fresh with REAL cancels and re-posts (without them the book grows
// forever). Quote placement uses the research
// distributions; the center skews against observed book imbalance.
type Maker struct {
	Bot    int64
	Params MarketParams
	Env    Env

	Levels       int           // ladder depth per side
	BaseSpread   int           // quote steps between anchor and the first level
	RefreshDrift int           // re-quote when the anchor moved this many quote steps
	TTLMean      time.Duration // exponential order lifetime
	SkewStrength float64       // ImbalanceSkew strength
	// InvSkewStepsMax caps the inventory-driven quote shift (Avellaneda-
	// Stoikov flavor: long inventory shifts quotes down to sell it off).
	InvSkewStepsMax int
	// RebalanceFrac: when |inventory delta| exceeds this fraction of the
	// base float, place an aggressive reducing order during reconcile.
	RebalanceFrac float64

	seq       int64
	orders    map[string]*makerOrder // omsOrderId -> order
	nextAt    time.Time
	nextRecAt time.Time // next reconcile
	holdOff   time.Time // placement backoff (e.g. after OPEN_ORDER_LIMIT)
	sellFirst bool
	invDelta  float64 // base-asset inventory minus float target (from reconcile)
}

type makerOrder struct {
	side     string
	center   oms.Money // the quote center it was placed around
	placedAt time.Time
	ttl      time.Duration
}

func NewMaker(bot int64, p MarketParams, env Env) *Maker {
	return &Maker{
		Bot: bot, Params: p, Env: env,
		Levels: 3, BaseSpread: 2, RefreshDrift: 6,
		TTLMean: 25 * time.Second, SkewStrength: 0.2,
		InvSkewStepsMax: 6, RebalanceFrac: 0.3,
		orders: map[string]*makerOrder{},
		// Stagger first reconciles across the population.
		nextRecAt: env.now().Add(time.Duration(rand.Int63n(int64(30 * time.Second)))),
	}
}

// HasOrder reports whether this maker owns the given omsOrderId (scheduler
// uses it to route WS order events; same goroutine as Step).
func (m *Maker) HasOrder(id string) bool {
	_, ok := m.orders[id]
	return ok
}

// OnOrderEvent applies a pushed order update (gateway user stream): terminal orders
// leave the ladder immediately instead of waiting for TTL + cancel-404.
func (m *Maker) OnOrderEvent(o oms.OrderResponse) {
	if _, ok := m.orders[o.OrderID]; !ok {
		return
	}
	if oms.IsTerminalStatus(o.Status) {
		if o.Status == "FILLED" {
			m.Env.Stats.Fills.Add(1)
		}
		delete(m.orders, o.OrderID)
	}
}

// Due reports whether this maker wants a step now.
func (m *Maker) Due(now time.Time) bool { return now.After(m.nextAt) }

// Step reconciles the ladder once: drop stale quotes, top up missing ones.
// Every gateway op passes the governor; when throttled the rest of the step is
// skipped (retried on the next due cycle).
func (m *Maker) Step(ctx context.Context) {
	defer m.reschedule()
	state, ok := m.Env.Router.Snapshot(m.Params.Symbol)
	if !ok {
		return
	}
	book := m.Env.Feed.View(m.Params.ID)
	skew := int(dist.ImbalanceSkew(book.Imbalance, m.SkewStrength) * 8)
	skew += m.inventorySkewSteps()
	center, step := m.Params.quoteCenter(state.Anchor)
	center = m.Params.offsetSteps(center, skew, step)
	now := m.Env.now()

	// 1. Cancel quotes that aged out or drifted from the current center.
	drift := oms.Money(m.RefreshDrift) * step
	for id, o := range m.orders {
		expired := now.Sub(o.placedAt) > o.ttl
		drifted := o.center > center+drift || o.center < center-drift
		if !expired && !drifted {
			continue
		}
		if !m.Env.Governor.Allow(m.Bot, m.Params.ID, quoteUse(o.side)) {
			m.Env.Stats.Throttled.Add(1)
			continue // the other side has its own share
		}
		if err := m.Env.Client.CancelOrder(ctx, m.Bot, id); err != nil && !isGone(err) {
			m.Env.Stats.Errors.Add(1)
			logline.Errorf("[maker %d %s] cancel %s: %v", m.Bot, m.Params.Symbol, id, err)
			continue
		}
		// Cancelled: or 404: already filled/terminal, equally gone.
		m.Env.Stats.Cancelled.Add(1)
		delete(m.orders, id)
	}

	// 2. Top the ladder back up to Levels per side (unless the market is
	// paused by a breaker/halt or this bot is backing off).
	if m.Env.paused(m.Params.Symbol) || now.Before(m.holdOff) {
		return
	}
	counts := map[string]int{}
	for _, o := range m.orders {
		counts[o.side]++
	}
	// Both sides get their turn first equally often, and a refusal on one
	// side does not end the other.
	m.sellFirst = !m.sellFirst
	sides := []string{"BUY", "SELL"}
	if m.sellFirst {
		sides = []string{"SELL", "BUY"}
	}
	for _, side := range sides {
		for counts[side] < m.Levels && m.place(ctx, side, center, step) {
			counts[side]++
		}
	}
}

// inventorySkewSteps shifts the quote center against accumulated inventory:
// long inventory -> quote lower (sell it off), short -> higher.
func (m *Maker) inventorySkewSteps() int {
	if m.Params.BaseFloat <= 0 {
		return 0
	}
	frac := m.invDelta / m.Params.BaseFloat // -1..+1-ish
	steps := int(-frac * float64(m.InvSkewStepsMax) * 2)
	if steps > m.InvSkewStepsMax {
		steps = m.InvSkewStepsMax
	}
	if steps < -m.InvSkewStepsMax {
		steps = -m.InvSkewStepsMax
	}
	return steps
}

func (m *Maker) place(ctx context.Context, side string, center, step oms.Money) bool {
	if !m.Env.Governor.Allow(m.Bot, m.Params.ID, quoteUse(side)) {
		m.Env.Stats.Throttled.Add(1)
		return false
	}
	level := dist.ExponentialLevel(0.3)
	if level > 8 {
		level = 8
	}
	offset := m.BaseSpread + level
	if side == "BUY" {
		offset = -offset
	}
	price := m.Params.offsetSteps(center, offset, step)
	qty := dist.ClampQuantity(
		dist.ParetoQuantity(m.Params.MinQty*3, 1.5),
		m.Params.MinQty, m.Params.MaxQty,
	)
	m.seq++
	req := oms.CreateOrderRequest{
		UserID: m.Bot, MarketID: m.Params.ID, Side: side, OrderType: "LIMIT",
		TimeInForce: "GTC", Price: &price, Quantity: m.Params.quantity(qty, price),
	}
	resp, err := m.Env.Client.CreateOrder(ctx, req)
	if err != nil {
		m.Env.Stats.Errors.Add(1)
		logline.Errorf("[maker %d %s] create: %v", m.Bot, m.Params.Symbol, err)
		return false
	}
	if !resp.Accepted {
		m.Env.handleReject(resp.RejectReason)
		if resp.RejectReason == "OPEN_ORDER_LIMIT" {
			// Phantom or real, the fix is the same: reconcile against the
			// server NOW and stop placing briefly (oms#65 background).
			m.nextRecAt = m.Env.now()
			m.holdOff = m.Env.now().Add(10 * time.Second)
		}
		return false
	}
	m.Env.Stats.Placed.Add(1)
	ttl := time.Duration(rand.ExpFloat64() * float64(m.TTLMean))
	if ttl < 3*time.Second {
		ttl = 3 * time.Second
	}
	m.orders[resp.OrderID] = &makerOrder{side: side, center: center, placedAt: m.Env.now(), ttl: ttl}
	return true
}

func (m *Maker) reschedule() {
	// Jittered ~1.5-3.5s between reconcile passes per maker.
	m.nextAt = m.Env.now().Add(1500*time.Millisecond + time.Duration(rand.Int63n(2000))*time.Millisecond)
}

// ReconcileDue reports whether this maker's periodic server-truth sync is due.
func (m *Maker) ReconcileDue(now time.Time) bool { return now.After(m.nextRecAt) }

// Reconcile syncs local intended state with the server (closing the drift
// between the two): cancel server-side orphans on this maker's market (the
// bot user belongs to the sim alone, so any open order there that the maker
// does not track is a lost response or a previous run's quote), drop local
// entries the server no longer has, refresh
// inventory from balances, and rebalance runaway inventory with a reducing
// order. Runs on the scheduler goroutine (same as Step).
func (m *Maker) Reconcile(ctx context.Context) {
	defer func() {
		m.nextRecAt = m.Env.now().Add(25*time.Second + time.Duration(rand.Int63n(int64(10*time.Second))))
	}()

	active, err := m.Env.Client.ActiveOrders(ctx, m.Bot)
	if err != nil {
		m.Env.Stats.Errors.Add(1)
		logline.Errorf("[maker %d %s] reconcile list: %v", m.Bot, m.Params.Symbol, err)
		return
	}
	server := map[string]bool{}
	for _, o := range active {
		server[o.OrderID] = true
		if _, known := m.orders[o.OrderID]; known {
			continue
		}
		// Server-side orphan from a lost response or a previous run: cancel
		// anything on this market that we no longer intend.
		if int(o.MarketID) == m.Params.ID {
			if err := m.Env.Client.CancelOrder(ctx, m.Bot, o.OrderID); err == nil || isGone(err) {
				m.Env.Stats.Orphans.Add(1)
			}
		}
	}
	// Local entries the server no longer knows: filled or lost; drop them.
	for id := range m.orders {
		if !server[id] {
			delete(m.orders, id)
		}
	}

	// Inventory refresh from balances (total base vs the funding float).
	acct, err := m.Env.Client.GetAccount(ctx, m.Bot)
	if err != nil {
		return
	}
	for _, a := range acct.Assets {
		if int(a.AssetID) == m.Params.BaseAssetID {
			m.invDelta = a.Total.Float() - m.Params.BaseFloat
		}
	}

	// Rebalance runaway inventory INSIDE the market (an aggressive reducing
	// IOC at the touch) so books stay consistent; deposits stay a floor
	// guard only, or the sim would mask insolvency.
	if m.Params.BaseFloat > 0 && absF(m.invDelta) > m.RebalanceFrac*m.Params.BaseFloat {
		m.rebalance(ctx)
	}
}

func (m *Maker) rebalance(ctx context.Context) {
	if m.Env.paused(m.Params.Symbol) {
		return
	}
	book := m.Env.Feed.View(m.Params.ID)
	side, ref := "SELL", book.BestBid
	if m.invDelta < 0 {
		side, ref = "BUY", book.BestAsk
	}
	if ref <= 0 {
		return
	}
	if !m.Env.Governor.Allow(m.Bot, m.Params.ID, Flow) {
		m.Env.Stats.Throttled.Add(1)
		return
	}
	slip := 2
	if side == "SELL" {
		slip = -2
	}
	touch := m.Params.legalPrice(ref)
	price := m.Params.offsetSteps(touch, slip, m.Params.quoteStep(touch))
	qty := dist.ClampQuantity(absF(m.invDelta)/4, m.Params.MinQty, m.Params.MaxQty)
	m.seq++
	resp, err := m.Env.Client.CreateOrder(ctx, oms.CreateOrderRequest{
		UserID: m.Bot, MarketID: m.Params.ID, Side: side, OrderType: "LIMIT",
		TimeInForce: "IOC", Price: &price, Quantity: m.Params.quantity(qty, price),
	})
	if err != nil {
		m.Env.Stats.Errors.Add(1)
		return
	}
	if !resp.Accepted {
		m.Env.handleReject(resp.RejectReason)
		return
	}
	m.Env.Stats.Placed.Add(1)
	log.Printf("[maker %d %s] rebalancing inventory delta %.4f: %s %.4f @ %s",
		m.Bot, m.Params.Symbol, m.invDelta, side, qty, price)
}

func absF(f float64) float64 {
	if f < 0 {
		return -f
	}
	return f
}

// CancelAll best-effort clears this maker's live quotes (shutdown path;
// bypasses the governor).
func (m *Maker) CancelAll(ctx context.Context) {
	for id := range m.orders {
		if err := m.Env.Client.CancelOrder(ctx, m.Bot, id); err == nil || isGone(err) {
			delete(m.orders, id)
		}
	}
}

// isGone treats an order that is no longer open as convergence: 404
// NOT_FOUND or 409 NOT_OPEN (already terminal or unknown).
func isGone(err error) bool {
	return oms.IsGone(err)
}
