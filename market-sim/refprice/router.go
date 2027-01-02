package refprice

import (
	"context"
	"log"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/openexch/tools/market-sim/logline"
)

// Router owns the per-market anchor price. While the live source is active the
// anchor follows the live mid; on the fallback source it continues from the
// last price by that source's returns plus the artificial regimes. Two guards
// hold: the anchor stays a margin inside the engine's hard price band, and
// once orders may be out the rolling 60s move stays under the circuit-breaker
// threshold (5%/60s server-side; we cap well below it).
//
// A market the live source has no price for follows its fallback walk, whatever
// source is active.
//
// A live price outside the band margin is not followed and not clamped: the
// market is marked OutOfBand and its agents send no new orders until the live
// price is back inside.
//
// Failover (mode "auto"): live source unhealthy for FailAfter -> fallback;
// back only after the live source has been healthy for RecoverAfter
// (hysteresis). Manual modes pin a source. Switching itself never moves the
// anchor.
type Router struct {
	live     Source // may be nil (no Binance configured)
	fallback Source

	// Fail debounce lives in the live source's Healthy() staleness window;
	// RecoverAfter is the router-side hysteresis before switching back.
	RecoverAfter time.Duration
	MaxMove60s   float64 // max abs log-move per rolling 60s (default 0.03)
	MaxTickMove  float64 // max abs log-return applied per tick (default 0.005)
	// Grace is how long after Start the first live prices are waited for; no
	// failover happens before it is over (default 15s).
	Grace time.Duration

	mu       sync.RWMutex
	mode     string // "auto" | live.Name() | fallback.Name()
	active   string
	statuses map[string]*MarketState
	walks    map[string]*walk // the fallback walks by name
	now      func() time.Time
	stop     chan struct{}
	wg       sync.WaitGroup

	healthySince time.Time // live source healthy since (zero = unhealthy)
	graceUntil   time.Time // startup grace: no failover-out before this
	released     bool      // AwaitLive returned: orders may be out from here on
}

// MarketState is the router's per-market view agents read every step.
type MarketState struct {
	Symbol    string
	Anchor    float64 // current reference price
	bandLo    float64
	bandHi    float64
	TradeRate float64 // EWMA trades/sec hint from live taker flow
	TakerBias float64 // EWMA of taker direction, -1 (sells) .. +1 (buys)
	// Drift is the current regime trend (log-return/sec; 0 in calm periods).
	// Takers bias their direction with it so volume confirms the move.
	Drift float64
	// OutOfBand: the live price is outside the band margin, so the market
	// must not send new orders.
	OutOfBand bool

	live     float64 // latest live mid; 0 = none
	restored bool    // Anchor came from SetAnchor
	quoted   bool    // orders may be out: from here on every move is capped
	history  []anchorAt
}

// walk is one fallback price path: its regime and the markets that follow it.
type walk struct {
	name    string
	steady  bool // no regimes
	regime  *regime
	members []*MarketState
}

// align puts the members without a live price on one price before the first
// order: that of a member with a live price, else of one with a restored
// price. Markets of one walk then stay together.
func (w *walk) align() {
	from := w.members[0]
	for _, s := range w.members {
		if s.live > 0 && !s.OutOfBand {
			from = s
			break
		}
		if s.restored && !from.restored {
			from = s
		}
	}
	for _, s := range w.members {
		if s.live == 0 {
			s.Anchor = clampF(from.Anchor, s.bandLo, s.bandHi)
		}
	}
}

type anchorAt struct {
	t   time.Time
	log float64
}

type MarketBand struct {
	Symbol      string
	Walk        string // the fallback walk this market follows; markets may share one; "" = its own
	Steady      bool   // a pair that stands still, such as USDT-USD: no pumps and dumps
	AnchorStart float64
	BandLo      float64
	BandHi      float64
	MarginPct   float64 // kept as buffer inside each edge, in % of that edge
}

func NewRouter(live, fallback Source, bands []MarketBand) *Router {
	r := &Router{
		live:         live,
		fallback:     fallback,
		RecoverAfter: 60 * time.Second,
		MaxMove60s:   0.03,
		MaxTickMove:  0.005,
		Grace:        15 * time.Second,
		mode:         "auto",
		statuses:     map[string]*MarketState{},
		walks:        map[string]*walk{},
		now:          time.Now,
		stop:         make(chan struct{}),
	}
	for _, b := range bands {
		s := &MarketState{
			Symbol: b.Symbol,
			Anchor: b.AnchorStart,
			bandLo: b.BandLo * (1 + b.MarginPct/100),
			bandHi: b.BandHi * (1 - b.MarginPct/100),
		}
		r.statuses[b.Symbol] = s
		name := b.Walk
		if name == "" {
			name = b.Symbol
		}
		w := r.walks[name]
		if w == nil {
			w = &walk{name: name, steady: b.Steady, regime: newRegime(b.AnchorStart)}
			r.walks[name] = w
		}
		w.members = append(w.members, s)
	}
	r.active = r.fallback.Name()
	if live != nil {
		r.active = live.Name()
	}
	return r
}

func (r *Router) Start() {
	// Give the live source time to connect before failover can kick in
	// (Healthy() is false until the first message arrives).
	r.graceUntil = time.Now().Add(r.Grace)
	if r.live != nil {
		r.live.Start()
	}
	r.fallback.Start()
	r.wg.Add(1)
	go r.run()
}

func (r *Router) Stop() {
	close(r.stop)
	r.wg.Wait()
	if r.live != nil {
		r.live.Stop()
	}
	r.fallback.Stop()
}

// AwaitLive blocks until every market has a live price, or the startup grace
// is over, or no live source is active. Call it after Start and before the
// first order: until it returns, live prices are taken without the move caps.
func (r *Router) AwaitLive(ctx context.Context) error {
	poll := time.NewTicker(20 * time.Millisecond)
	defer poll.Stop()
	for !r.release(time.Now().After(r.graceUntil)) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-poll.C:
		}
	}
	return nil
}

// release ends the uncapped phase when nothing is left to wait for, or when
// force is set.
func (r *Router) release(force bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	var missing []string
	if r.live != nil && r.active == r.live.Name() {
		for sym, s := range r.statuses {
			if s.live == 0 {
				missing = append(missing, sym)
			}
		}
	}
	if len(missing) > 0 {
		if !force {
			return false
		}
		sort.Strings(missing)
		logline.Warnf("[refprice] no live price within %s for %v: starting from the last known price", r.Grace, missing)
	}
	r.released = true
	for _, w := range r.walks {
		w.align()
		w.regime = newRegime(w.members[0].Anchor)
	}
	for _, s := range r.statuses {
		s.quoted = !s.OutOfBand
	}
	return true
}

// Snapshot returns a copy of the market state for agent decision-making.
func (r *Router) Snapshot(symbol string) (MarketState, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.statuses[symbol]
	if !ok {
		return MarketState{}, false
	}
	return MarketState{Symbol: s.Symbol, Anchor: s.Anchor, TradeRate: s.TradeRate,
		TakerBias: s.TakerBias, Drift: s.Drift, OutOfBand: s.OutOfBand}, true
}

// Anchors returns the current anchor per market (persistence snapshot).
func (r *Router) Anchors() map[string]float64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]float64, len(r.statuses))
	for sym, s := range r.statuses {
		out[sym] = s.Anchor
	}
	return out
}

// SetAnchor overrides a market's anchor (persistence restore). A price outside
// the band margin is ignored. Call before Start.
func (r *Router) SetAnchor(symbol string, anchor float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.statuses[symbol]
	if !ok {
		return
	}
	if !(anchor >= s.bandLo && anchor <= s.bandHi) {
		logline.Warnf("[refprice] %s: restored price %g is outside %g..%g, ignored", symbol, anchor, s.bandLo, s.bandHi)
		return
	}
	s.Anchor, s.restored = anchor, true
}

// ActiveSource reports which source currently drives anchors.
func (r *Router) ActiveSource() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.active
}

// SetMode switches routing: "auto", or a source name to pin. The anchors
// continue from where they are.
func (r *Router) SetMode(mode string) bool {
	valid := mode == "auto" || mode == r.fallback.Name() || (r.live != nil && mode == r.live.Name())
	if !valid {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mode = mode
	if mode != "auto" {
		r.activate(mode)
	}
	log.Printf("[refprice] mode=%s active=%s", r.mode, r.active)
	return true
}

// activate makes name the active source (mu held).
func (r *Router) activate(name string) {
	if name == r.active {
		return
	}
	r.active = name
	for _, s := range r.statuses {
		s.Drift = 0
		if name != r.fallback.Name() {
			continue
		}
		// What the live source said last is old by the time it is back.
		s.live = 0
		s.OutOfBand = false
		s.quoted = r.released
	}
	// The fallback walks on from the last price.
	if name == r.fallback.Name() {
		for _, w := range r.walks {
			w.regime = newRegime(w.members[0].Anchor)
		}
	}
}

func (r *Router) run() {
	defer r.wg.Done()
	health := time.NewTicker(time.Second)
	defer health.Stop()
	const regimeStep = 250 * time.Millisecond
	regimes := time.NewTicker(regimeStep)
	defer regimes.Stop()
	var liveTicks <-chan RefTick
	if r.live != nil {
		liveTicks = r.live.Ticks()
	}
	for {
		select {
		case <-r.stop:
			return
		case t := <-liveTicks:
			r.consume(r.live.Name(), t)
		case t := <-r.fallback.Ticks():
			r.consume(r.fallback.Name(), t)
		case <-regimes.C:
			r.advance(regimeStep)
		case <-health.C:
			r.checkFailover()
		}
	}
}

func (r *Router) consume(from string, t RefTick) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if from == r.fallback.Name() {
		if w := r.walks[t.Symbol]; w != nil && t.LogReturn != 0 {
			for _, s := range w.members {
				if r.walking(s) {
					r.move(s, s.Anchor*math.Exp(t.LogReturn))
				}
			}
		}
		return
	}
	s, ok := r.statuses[t.Symbol]
	if !ok {
		return
	}
	// Taker-flow hints inform bias regardless of which source drives price.
	if t.TakerSide != "" {
		dir := 1.0
		if t.TakerSide == "SELL" {
			dir = -1
		}
		s.TakerBias = 0.95*s.TakerBias + 0.05*dir
		s.TradeRate = 0.98*s.TradeRate + 0.02 // decayed count; ~trades/sec at steady flow
		return
	}
	if t.Mid > 0 && !math.IsInf(t.Mid, 1) {
		if s.live == 0 {
			s.Drift = 0
		}
		s.live = t.Mid
		if from == r.active {
			r.follow(s)
		}
	}
}

// walking: the market's price comes from its fallback walk.
func (r *Router) walking(s *MarketState) bool {
	return r.active == r.fallback.Name() || r.released && s.live == 0
}

// advance moves the clock of the price by dt. On the fallback source the
// regimes run, ON TOP of that source's returns; on the live source a gap the
// move caps left between the anchor and the live price closes, and a market
// without a live price has its regimes too.
func (r *Router) advance(dt time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active != r.fallback.Name() {
		for _, s := range r.statuses {
			r.follow(s)
		}
	}
	for _, w := range r.walks {
		var members []*MarketState
		for _, s := range w.members {
			if r.walking(s) {
				members = append(members, s)
			}
		}
		if len(members) == 0 || w.steady {
			continue
		}
		ret := w.regime.step(w.name, members[0].Anchor, dt)
		for _, s := range members {
			s.Drift = w.regime.drift
			if ret != 0 {
				r.move(s, s.Anchor*math.Exp(ret))
			}
		}
	}
}

// follow brings the anchor to the live price: at once while no order of this
// market can be out, under the move caps afterwards.
func (r *Router) follow(s *MarketState) {
	if s.live == 0 {
		return
	}
	if outside := s.live < s.bandLo || s.live > s.bandHi; outside != s.OutOfBand {
		s.OutOfBand = outside
		if outside {
			logline.Warnf("[refprice] %s: live price %g is outside %g..%g, new orders paused", s.Symbol, s.live, s.bandLo, s.bandHi)
		} else {
			log.Printf("[refprice] %s: live price %g is back inside the band margin, orders resume", s.Symbol, s.live)
		}
	}
	switch {
	case s.OutOfBand:
	case !s.quoted:
		s.Anchor = s.live
		s.history = nil
		s.quoted = r.released
	case s.Anchor != s.live:
		r.move(s, s.live)
	}
}

// move brings the anchor towards target, as far as the move caps and the band
// margin allow.
func (r *Router) move(s *MarketState, target float64) {
	now := r.now()
	logAnchor := math.Log(s.Anchor)
	want := math.Log(target)
	next := clampF(want, logAnchor-r.MaxTickMove, logAnchor+r.MaxTickMove)

	// Rolling 60s guard: never move more than MaxMove60s from the oldest
	// anchor in the window (stays clear of the 5%/60s circuit breaker).
	s.history = append(s.history, anchorAt{now, logAnchor})
	for len(s.history) > 1 && now.Sub(s.history[0].t) > 60*time.Second {
		s.history = s.history[1:]
	}
	oldest := s.history[0].log
	next = clampF(next, oldest-r.MaxMove60s, oldest+r.MaxMove60s)

	anchor := target // exactly, unless a cap binds
	if next != want {
		anchor = math.Exp(next)
	}
	s.Anchor = clampF(anchor, s.bandLo, s.bandHi)
	// Fallback also decays trade rate so bias fades without live flow.
	s.TradeRate *= 0.999
}

func (r *Router) checkFailover() {
	if r.live == nil {
		return
	}
	liveHealthy := r.live.Healthy()
	r.mu.Lock()
	defer r.mu.Unlock()
	if liveHealthy {
		if r.healthySince.IsZero() {
			r.healthySince = time.Now()
		}
	} else {
		r.healthySince = time.Time{}
	}
	if r.mode != "auto" {
		return
	}
	liveName, fbName := r.live.Name(), r.fallback.Name()
	switch r.active {
	case liveName:
		// The source's own staleness window (~10s of silence flips
		// Healthy() to false) provides the fail debounce; the startup
		// grace covers the connect window before the first message.
		if !liveHealthy && time.Now().After(r.graceUntil) {
			r.activate(fbName)
			logline.Warnf("[refprice] live source unhealthy -> failover to %s", fbName)
		}
	case fbName:
		if liveHealthy && time.Since(r.healthySince) >= r.RecoverAfter {
			r.activate(liveName)
			log.Printf("[refprice] live source stable %s -> back to %s", r.RecoverAfter, liveName)
		}
	}
}

func clampF(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
