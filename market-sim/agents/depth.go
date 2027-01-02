package agents

import (
	"context"
	"math/rand"
	"sort"
	"time"

	"github.com/openexch/tools/market-sim/dist"
	"github.com/openexch/tools/market-sim/logline"
	"github.com/openexch/tools/market-sim/oms"
)

// Depth is the book-floor keeper: it maintains a wide ladder of resting
// orders on BOTH sides so the visible book never thins out. The market
// gateway broadcasts at most 20 levels per side (GatewayOrderBook
// MAX_LEVELS); this agent holds ~25 distinct engine-side levels per side so
// the visible 20 stay full even while takers eat the touch.
type Depth struct {
	Bot    int64
	Side   string // "BUY" or "SELL": one bot per side so a fast move can be re-laddered within per-user rate limits
	Params MarketParams
	Env    Env

	Levels  int // ladder depth (target distinct price levels on this side)
	TTLMean time.Duration

	seq    int64
	orders map[string]*depthOrder
	nextAt time.Time
	// lastForcedRec rate-limits the thin-book emergency reconcile.
	lastForcedRec time.Time
}

type depthOrder struct {
	side     string
	price    oms.Money
	offset   int // quote steps from center at placement
	placedAt time.Time
	ttl      time.Duration
}

// depthSpare is how many rungs the ladder may be short of its target before
// crossed rungs are left alone, and how many it may be over it while the price
// moves. A visible side is 20 levels.
const depthSpare = 10

func NewDepth(bot int64, side string, p MarketParams, env Env) *Depth {
	return &Depth{
		Bot: bot, Side: side, Params: p, Env: env,
		// 35 rungs = 15 spare beyond the gateway's 20 visible levels, so
		// takers eating the near rungs during a move never thin the
		// visible book below 20.
		Levels: 35, TTLMean: 4 * time.Minute,
		orders: map[string]*depthOrder{},
	}
}

func (d *Depth) Due(now time.Time) bool { return now.After(d.nextAt) }

// OnOrderEvent applies a pushed order update (gateway user stream). Without this,
// rungs eaten by takers during a pump/dump stayed in d.orders as zombies
// until the 45s reconcile: the keeper believed the ladder was full and
// placed NOTHING while the visible side drained (the drained-book bug).
func (d *Depth) OnOrderEvent(o oms.OrderResponse) {
	if _, ok := d.orders[o.OrderID]; !ok {
		return
	}
	if oms.IsTerminalStatus(o.Status) {
		if o.Status == "FILLED" {
			d.Env.Stats.Fills.Add(1)
		}
		delete(d.orders, o.OrderID)
	}
}

// Step slides the ladder with the anchor: cancel rungs that fell out of the
// window (or crossed the center after a move), then fill empty rungs. Ops
// are budgeted per step so a fast move re-ladders over a few seconds rather
// than bursting through the rate governor.
func (d *Depth) Step(ctx context.Context) {
	state, ok := d.Env.Router.Snapshot(d.Params.Symbol)
	if !ok {
		d.nextAt = d.Env.now().Add(time.Second)
		return
	}
	// One rung per quote step at the current reference price: 35 rungs span
	// about 0.5% of price on every market.
	center, step := d.Params.quoteCenter(state.Anchor)
	now := d.Env.now()

	// Safety net for dropped WS events: if OUR side of the visible book is
	// thin while the local ladder claims to be full, some entries are
	// zombies (filled orders we never heard about): reconcile against the
	// server now instead of waiting for the 45s sweep, so the refill below
	// works from real occupancy.
	if len(d.orders) >= d.Levels*3/4 && now.Sub(d.lastForcedRec) > 3*time.Second {
		book := d.Env.Feed.View(d.Params.ID)
		visible := len(book.Bids)
		if d.Side == "SELL" {
			visible = len(book.Asks)
		}
		if visible < 16 {
			d.lastForcedRec = now
			d.Reconcile(ctx)
		}
	}
	// Separate budgets so a sliding window (cancels at the far end) can
	// never starve rebuilding the near end.
	cancelBudget, placeBudget := 5, 10

	// The ladder starts behind the makers (they own the touch region).
	minOff := 4
	maxOff := minOff + d.Levels - 1

	// 1. Trim. A cancel and the quote that replaces it both cost budget, so a
	// moving price is followed by placing first and tidying up later:
	//   - Rungs the price has crossed are priced wrong and quotes of the other
	//     side would only trade against them: they go first, but not while the
	//     rest of the ladder is thin (then the budget goes to new rungs).
	//   - Expired rungs and rungs behind the window go, farthest first, once
	//     the window is complete or depthSpare rungs have piled up. A deep rung
	//     left behind by a move is still one of the top-20 visible levels.
	type rung struct {
		id  string
		off int
	}
	var trim, spare []rung
	inWindow := map[int]bool{}
	for id, o := range d.orders {
		off := d.stepsFrom(center, o.price, step)
		switch {
		case off < minOff-1:
			trim = append(trim, rung{id, off})
		case off > maxOff+3 || now.Sub(o.placedAt) > o.ttl:
			spare = append(spare, rung{id, off})
		}
		if off >= minOff && off <= maxOff {
			inWindow[off] = true
		}
	}
	sort.Slice(trim, func(i, j int) bool { return trim[i].off < trim[j].off })
	sort.Slice(spare, func(i, j int) bool { return spare[i].off > spare[j].off })
	useful := len(d.orders) - len(trim)
	if useful < d.Levels-depthSpare {
		trim = nil
	}
	if complete := len(inWindow) == d.Levels; useful >= d.Levels && complete || useful >= d.Levels+depthSpare {
		trim = append(trim, spare...)
	}
	for _, r := range trim {
		if cancelBudget == 0 {
			break
		}
		if !d.Env.Governor.Allow(d.Bot, d.Params.ID, quoteUse(d.Side)) {
			d.Env.Stats.Throttled.Add(1)
			break
		}
		cancelBudget--
		if err := d.Env.Client.CancelOrder(ctx, d.Bot, r.id); err != nil && !isGone(err) {
			d.Env.Stats.Errors.Add(1)
			continue
		}
		d.Env.Stats.Cancelled.Add(1)
		delete(d.orders, r.id)
	}

	// 2. Fill empty rungs, nearest first.
	deficit := 0
	if !d.Env.paused(d.Params.Symbol) {
		occupied := map[int]bool{}
		for _, o := range d.orders {
			occupied[d.stepsFrom(center, o.price, step)] = true
		}
		for i := 0; i < d.Levels; i++ {
			off := minOff + i
			if occupied[off] {
				continue
			}
			if placeBudget == 0 {
				deficit++
				continue
			}
			if !d.place(ctx, center, step, off) {
				deficit++
				placeBudget = 0
				continue
			}
			placeBudget--
			occupied[off] = true
		}
	}

	// Catch up at every tick while rungs are missing, so the ladder gets the
	// side's budget before the makers do; idle cadence otherwise.
	if deficit > 0 {
		d.nextAt = now
	} else {
		d.nextAt = d.Env.now().Add(1200*time.Millisecond + time.Duration(rand.Int63n(1200))*time.Millisecond)
	}
}

// stepsFrom returns how many quote steps price sits from center on this bot's
// side (positive = correct side of the book; negative = crossed after a move),
// rounded so slightly-drifted orders still count as occupying their rung.
func (d *Depth) stepsFrom(center, price, step oms.Money) int {
	diff := int((center - price).RoundToTick(step) / step)
	if d.Side == "SELL" {
		return -diff
	}
	return diff
}

func (d *Depth) place(ctx context.Context, center, step oms.Money, off int) bool {
	if !d.Env.Governor.Allow(d.Bot, d.Params.ID, quoteUse(d.Side)) {
		d.Env.Stats.Throttled.Add(1)
		return false
	}
	o := off
	if d.Side == "BUY" {
		o = -off
	}
	price := d.Params.offsetSteps(center, o, step)
	// Depth qty grows away from the touch (the classic depth profile).
	scale := 1 + float64(off)/8
	qty := dist.ClampQuantity(dist.ParetoQuantity(d.Params.MinQty*3, 1.5)*scale,
		d.Params.MinQty, d.Params.MaxQty)
	d.seq++
	resp, err := d.Env.Client.CreateOrder(ctx, oms.CreateOrderRequest{
		UserID: d.Bot, MarketID: d.Params.ID, Side: d.Side, OrderType: "LIMIT",
		TimeInForce: "GTC", Price: &price, Quantity: d.Params.quantity(qty, price),
	})
	if err != nil {
		d.Env.Stats.Errors.Add(1)
		logline.Errorf("[depth %d %s] create: %v", d.Bot, d.Params.Symbol, err)
		return false
	}
	if !resp.Accepted {
		d.Env.handleReject(resp.RejectReason)
		return false
	}
	d.Env.Stats.Placed.Add(1)
	ttl := time.Duration(rand.ExpFloat64() * float64(d.TTLMean))
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}
	d.orders[resp.OrderID] = &depthOrder{side: d.Side, price: price, offset: off, placedAt: d.Env.now(), ttl: ttl}
	return true
}

// Reconcile drops local entries the server no longer has (fills/losses) and
// cancels server orders on this market the keeper does not track (a lost
// response or a previous run's rungs, which would stay in the book at an old
// price for good). It is false when the budget ran out before it was done.
func (d *Depth) Reconcile(ctx context.Context) bool {
	active, err := d.Env.Client.ActiveOrders(ctx, d.Bot)
	if err != nil {
		return true
	}
	server := map[string]bool{}
	for _, o := range active {
		server[o.OrderID] = true
	}
	for id := range d.orders {
		if !server[id] {
			delete(d.orders, id)
		}
	}
	for _, o := range active {
		if _, known := d.orders[o.OrderID]; known || int(o.MarketID) != d.Params.ID {
			continue
		}
		if !d.Env.Governor.Allow(d.Bot, d.Params.ID, quoteUse(d.Side)) {
			d.Env.Stats.Throttled.Add(1)
			return false
		}
		if err := d.Env.Client.CancelOrder(ctx, d.Bot, o.OrderID); err == nil || isGone(err) {
			d.Env.Stats.Orphans.Add(1)
		}
	}
	return true
}

// CancelAll clears the ladder (shutdown path).
func (d *Depth) CancelAll(ctx context.Context) {
	for id := range d.orders {
		if err := d.Env.Client.CancelOrder(ctx, d.Bot, id); err == nil || isGone(err) {
			delete(d.orders, id)
		}
	}
}
