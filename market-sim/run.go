package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"github.com/openexch/tools/market-sim/agents"
	"github.com/openexch/tools/market-sim/feed"
	"github.com/openexch/tools/market-sim/health"
	"github.com/openexch/tools/market-sim/oms"
	"github.com/openexch/tools/market-sim/refprice"
)

// pump forwards user-WS order events into a scheduler's fill channel
// (drop-on-full; the reconciler covers losses).
func pump(in <-chan oms.OrderResponse, out chan<- oms.OrderResponse) {
	for o := range in {
		select {
		case out <- o:
		default:
		}
	}
}

// passiveChecks derives health from the flow the agents already generate:
// gateway readiness (/api/v2/status), market-data freshness, recent fills and
// the outcome of the last funding pass.
func passiveChecks(ctx context.Context, cfg *Config, client *oms.Client, feedClient *feed.Client,
	stats *agents.Stats, funding *fundingState, registry *health.Registry) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	lastFills := stats.Fills.Load()
	lastFillAt := time.Now()
	startedAt := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := client.Health(hctx)
			cancel()
			detail := ""
			if err != nil {
				detail = err.Error()
			}
			registry.Set("gateway_ready", err == nil, detail, true)

			ok, detail := marketDataFreshState(cfg.Markets, feedClient.View, time.Now())
			registry.Set("market_data_fresh", ok, detail, true)

			// The takers guarantee steady fills; silence means the trade
			// path (core -> gateway -> user stream) stopped working end-to-end.
			if f := stats.Fills.Load(); f != lastFills {
				lastFills = f
				lastFillAt = time.Now()
			}
			quiet := time.Since(lastFillAt)
			registry.Set("fills_recent", quiet < 5*time.Minute,
				fmt.Sprintf("last fill %s ago", quiet.Truncate(time.Second)), true)

			ok, detail = funding.state(time.Now())
			registry.Set("bot_funding", ok, detail, true)

			// Book depth floor: the gateway broadcasts up to 20 levels per
			// side; the depth keeper's job is to keep that view full. Warmup
			// grace covers ladder build-up after a (re)start.
			if time.Since(startedAt) < 2*time.Minute {
				registry.Set("book_depth", true, "warming up", true)
			} else {
				ok, detail := bookDepthState(cfg.Markets, feedClient.View, time.Now())
				registry.Set("book_depth", ok, detail, true)
			}
		}
	}
}

// Population split within each market's bot pool (10 bots per market).
const (
	makersPerMarket = 4
	takersPerMarket = 3
	depthPerMarket  = 2 // one per SIDE: a fast move re-ladders within per-user rate limits
	noisePerMarket  = 1
)

// newGovernor shares globalOps operations a second between the markets.
//
// The per-bot ceiling stays under the gateway per-principal budget (GATEWAY_PRINCIPAL_RATE);
// the depth keepers need burst room to re-ladder through a price move.
func newGovernor(cfg *Config, globalOps float64, now func() time.Time) *agents.Governor {
	var markets []int
	for _, m := range cfg.Markets {
		markets = append(markets, m.ID)
	}
	return agents.NewGovernor(globalOps, markets, 8, 20, now)
}

// newPopulation builds the agents of market index i on env.
func newPopulation(cfg *Config, i int, env agents.Env) *agents.Scheduler {
	m := cfg.Markets[i]
	params := agents.MarketParams{
		ID: m.ID, Symbol: m.Symbol, Tick: m.Tick, Lot: m.Lot, MaxQuantity: m.MaxQuantity,
		BandLo: m.BandLo, BandHi: m.BandHi,
		MinQty: m.MinQty, MaxQty: m.MaxQty,
		BaseFloat: m.BaseFloat.Float(), BaseAssetID: m.BaseAssetID,
	}
	s := &agents.Scheduler{Symbol: m.Symbol, Fills: make(chan oms.OrderResponse, 256)}
	bots := cfg.Bots(i)
	next := func(n int) []int64 {
		if n > len(bots) {
			n = len(bots)
		}
		out := bots[:n]
		bots = bots[n:]
		return out
	}
	for _, bot := range next(makersPerMarket) {
		s.Makers = append(s.Makers, agents.NewMaker(bot, params, env))
	}
	for _, bot := range next(takersPerMarket) {
		s.Takers = append(s.Takers, agents.NewTaker(bot, params, env))
	}
	for k, bot := range next(depthPerMarket) {
		s.Depth = append(s.Depth, agents.NewDepth(bot, []string{"BUY", "SELL"}[k%2], params, env))
	}
	for _, bot := range next(noisePerMarket) {
		s.Noise = append(s.Noise, agents.NewNoise(bot, params, env))
	}
	// The liquidity backstop: one privileged bot per market that wakes only
	// when the book goes one-sided or crossed (e.g. after a regime dump) and
	// otherwise stays dormant.
	if cfg.StabilizerEnabled {
		s.Stabilizer = agents.NewStabilizer(cfg.StabilizerBot(i), params, env)
	}
	return s
}

// fallbackWalks answers the random walks of the fallback price source and the
// band of every market. Markets on the same base asset share one walk, so
// BTC-USD and BTC-USDT never drift apart.
func fallbackWalks(cfg *Config) ([]refprice.GBMMarket, []refprice.MarketBand) {
	var walks []refprice.GBMMarket
	var bands []refprice.MarketBand
	seen := map[string]bool{}
	for _, m := range cfg.Markets {
		base, _ := m.Codes()
		if !seen[base] {
			seen[base] = true
			walks = append(walks, refprice.GBMMarket{Symbol: base, VolPerSec: m.VolPerSec})
		}
		bands = append(bands, refprice.MarketBand{
			Symbol: m.Symbol, Walk: base, AnchorStart: m.AnchorStart.Float(),
			BandLo: m.BandLo.Float(), BandHi: m.BandHi.Float(), MarginPct: cfg.BandMarginPct,
		})
	}
	return walks, bands
}

// HealthOpts carries the Phase 3 observability configuration.
type HealthOpts struct {
	Addr       string // health server listen address ("" = disabled)
	CORSOrigin string // demo UI origin asserted by the CORS canary
	PublicURL  string // public gateway edge to probe ("" = local only)
	EdgeWSURL  string // public market-data WS; "" registers edge_feed_fresh as a failing critical check
}

// edgeLagTracker measures the public path's ADDED latency by same-clock
// diffing: the local and edge feed clients both see every BOOK_DELTA of the
// watched market, identified by its unique v4 bookVersion, and both run on
// this process's clock. Replayed deltas (subscribe/refresh re-sends after a
// reconnect) would pair a fresh edge arrival with a stale local one: the
// first edge arrival consumes the pair, and samples over lagMaxSample are
// discarded rather than poisoning the average.
type edgeLagTracker struct {
	mu      sync.Mutex
	local   map[int64]time.Time
	order   []int64 // insertion order, for eviction
	ewmaMs  float64
	samples uint64
}

const (
	lagWindow    = 4096
	lagMaxSample = 2 * time.Second
)

func newEdgeLagTracker() *edgeLagTracker {
	return &edgeLagTracker{local: make(map[int64]time.Time, lagWindow)}
}

func (t *edgeLagTracker) recordLocal(v int64) {
	now := time.Now()
	t.mu.Lock()
	if _, dup := t.local[v]; !dup {
		t.local[v] = now
		t.order = append(t.order, v)
		if len(t.order) > lagWindow {
			delete(t.local, t.order[0])
			t.order = t.order[1:]
		}
	}
	t.mu.Unlock()
}

func (t *edgeLagTracker) recordEdge(v int64) {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	at, ok := t.local[v]
	if !ok {
		return
	}
	delete(t.local, v) // first edge arrival wins; replays cannot resample
	lag := now.Sub(at)
	if lag < 0 || lag > lagMaxSample {
		return
	}
	ms := float64(lag.Microseconds()) / 1000.0
	if t.samples == 0 {
		t.ewmaMs = ms
	} else {
		t.ewmaMs = 0.8*t.ewmaMs + 0.2*ms
	}
	t.samples++
}

// LagMs returns the smoothed latency added by the public path, or -1 before any sample.
func (t *edgeLagTracker) LagMs() float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.samples == 0 {
		return -1
	}
	return t.ewmaMs
}

// edgeFeedCheck proves the path real viewers use: the public market-data
// WebSocket (on the box: Cloudflare, the reverse proxy, the market-data
// service). The local feed staying fresh while this one stalls is exactly a
// half-open publisher or a broken public hop: the service is healthy but the
// viewers see a frozen feed. Critical: a stale edge is a demo outage.
func edgeFeedCheck(ctx context.Context, edgeFeed *feed.Client, market MarketSpec, lag *edgeLagTracker, registry *health.Registry) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	startedAt := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if time.Since(startedAt) < 90*time.Second {
				registry.Set("edge_feed_fresh", true, "warming up", true)
				continue
			}
			ok, detail := edgeFeedState(market, edgeFeed.View, lag.LagMs(), time.Now())
			registry.Set("edge_feed_fresh", ok, detail, true)
		}
	}
}

// loadAnchors restores persisted reference prices so a restart without the
// live source continues where it left off instead of snapping back to the
// configured anchor start. A live price replaces them.
func loadAnchors(path string, router *refprice.Router) {
	if path == "" {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return // first run
	}
	var anchors map[string]float64
	if json.Unmarshal(data, &anchors) != nil {
		return
	}
	for sym, a := range anchors {
		router.SetAnchor(sym, a)
	}
	log.Printf("[run] restored anchors from %s: %v", path, anchors)
}

func saveAnchors(path string, router *refprice.Router) {
	if path == "" {
		return
	}
	data, err := json.MarshalIndent(router.Anchors(), "", "  ")
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, data, 0644) == nil {
		os.Rename(tmp, path)
	}
}

// run wires the whole sim: reference-price router -> agents -> gateway, with the
// observed book closing the loop, and blocks until ctx is cancelled.
func run(ctx context.Context, cfg *Config, client *oms.Client, source, binanceURL string, globalOps float64, hOpts HealthOpts, anchorFile string) error {
	if err := client.Health(ctx); err != nil {
		return fmt.Errorf("gateway not ready: %w", err)
	}
	if err := seed(ctx, cfg, client); err != nil {
		return fmt.Errorf("seeding bots: %w", err)
	}
	funding := &fundingState{}
	funding.record(nil, time.Now())

	// Reference price: the live Binance mid, GBM fallback, inside the band.
	var binMkts []refprice.BinanceMarket
	var marketIDs []int
	for _, m := range cfg.Markets {
		if m.BinanceSym != "" {
			binMkts = append(binMkts, refprice.BinanceMarket{Symbol: m.Symbol, BinanceSym: m.BinanceSym})
		}
		marketIDs = append(marketIDs, m.ID)
	}
	var live refprice.Source
	if len(binMkts) > 0 && source != "gbm" {
		live = refprice.NewBinanceSource(binanceURL, binMkts)
	}
	gbmMkts, bands := fallbackWalks(cfg)
	router := refprice.NewRouter(live, refprice.NewGBMSource(gbmMkts, 0), bands)
	if !router.SetMode(source) {
		return fmt.Errorf("invalid -source %q", source)
	}
	loadAnchors(anchorFile, router)
	router.Start()
	defer router.Stop()
	// No order before the live price level is known (or the grace is over).
	if err := router.AwaitLive(ctx); err != nil {
		return nil // shutting down before the first order
	}

	// Observed book: the closed loop against the real exchange.
	feedClient := feed.NewClient(cfg.MarketWSURL, marketIDs)
	// Edge-lag measurement taps BOTH feeds for the watched market's deltas;
	// callbacks must be in place before Start (plain field, no lock).
	var edgeLag *edgeLagTracker
	if hOpts.EdgeWSURL != "" {
		edgeLag = newEdgeLagTracker()
		watchID := cfg.Markets[0].ID
		feedClient.OnFrameVersion = func(marketID int, v int64) {
			if marketID == watchID {
				edgeLag.recordLocal(v)
			}
		}
	}
	feedClient.Start()
	defer feedClient.Stop()

	governor := newGovernor(cfg, globalOps, time.Now)
	stats := agents.NewStats()

	// User stream followers (oe-stream /ws/v2), one per followed bot; each
	// authenticates with its own credential in a header.
	follow := func(bot int64, s *agents.Scheduler) *oms.UserWS {
		if cfg.StreamURL == "" {
			return nil
		}
		f := oms.NewUserWS(cfg.StreamURL, client.Creds, bot, 128)
		f.Start()
		go pump(f.Out, s.Fills)
		return f
	}

	var schedulers []*agents.Scheduler
	var followers []*oms.UserWS
	var healths []*agents.MarketHealth
	for i, m := range cfg.Markets {
		mh := &agents.MarketHealth{Symbol: m.Symbol}
		healths = append(healths, mh)
		s := newPopulation(cfg, i, agents.Env{Client: client, Router: router, Feed: feedClient,
			Governor: governor, Stats: stats, Health: mh})
		// Follow the order updates of every bot that keeps resting quotes, so
		// fills leave its ladder promptly (reconcile remains the safety net
		// for drops).
		var quoting []int64
		for _, mk := range s.Makers {
			quoting = append(quoting, mk.Bot)
		}
		for _, d := range s.Depth {
			quoting = append(quoting, d.Bot)
		}
		if s.Stabilizer != nil {
			quoting = append(quoting, s.Stabilizer.Bot)
		}
		for _, bot := range quoting {
			if f := follow(bot, s); f != nil {
				followers = append(followers, f)
			}
		}
		schedulers = append(schedulers, s)
		s.Start()
	}
	defer func() {
		for _, f := range followers {
			f.Stop()
		}
	}()
	log.Printf("[run] simulating %d markets, %d makers + %d takers + %d noise each, source=%s",
		len(cfg.Markets), makersPerMarket, takersPerMarket, noisePerMarket, router.ActiveSource())

	// Phase 3: observability: the sim doubles as the demo canary.
	if hOpts.Addr != "" {
		registry := health.NewRegistry()
		cm := cfg.CanaryMarket()
		canary := &health.Canary{
			Client: client, Router: router, Registry: registry, Bot: cfg.CanaryBot,
			MarketID: cm.ID, Symbol: cm.Symbol, Tick: cm.Tick,
			BandLo: cm.BandLo, BandHi: cm.BandHi, Qty: cm.Quantity(cm.MinQty),
		}
		go canary.Run(ctx)

		targets := []health.Target{{Name: "local", BaseURL: cfg.GatewayURL, Critical: true}}
		if hOpts.PublicURL != "" {
			targets = append(targets, health.Target{Name: "public", BaseURL: hOpts.PublicURL, Critical: true})
		}
		cors := &health.CORSProbe{Registry: registry, Origin: hOpts.CORSOrigin, Targets: targets}
		go cors.Run(ctx)

		go passiveChecks(ctx, cfg, client, feedClient, stats, funding, registry)

		// Watch the PUBLIC viewer path with its own feed client,
		// subscribed to the first market only: one edge connection suffices
		// to prove freshness on the public market host's feed.
		var edgeFeed *feed.Client
		if hOpts.EdgeWSURL != "" {
			edgeFeed = feed.NewClient(hOpts.EdgeWSURL, []int{cfg.Markets[0].ID})
			edgeFeed.OnFrameVersion = func(_ int, v int64) { edgeLag.recordEdge(v) }
			edgeFeed.Start()
			defer edgeFeed.Stop()
			go edgeFeedCheck(ctx, edgeFeed, cfg.Markets[0], edgeLag, registry)
		} else {
			// No edge URL => the freshness check never runs. Register it as a
			// failing critical check rather than leaving it unregistered, so a
			// misconfigured deploy reads unhealthy instead of silently green.
			registerEdgeFeedUnset(registry)
		}

		hs := &health.Server{
			Addr: hOpts.Addr, Registry: registry, Stats: stats, Router: router, Canary: canary,
			FeedStale: func() map[string]float64 {
				out := map[string]float64{}
				for _, m := range cfg.Markets {
					out[m.Symbol] = time.Since(feedClient.View(m.ID).LastMsgAt).Seconds()
				}
				return out
			},
			EdgeStale: func() float64 {
				if edgeFeed == nil {
					return -1 // check disabled
				}
				return time.Since(edgeFeed.View(cfg.Markets[0].ID).LastMsgAt).Seconds()
			},
			EdgeLag: func() float64 {
				if edgeLag == nil {
					return -1
				}
				return edgeLag.LagMs()
			},
			Pause: func(p bool) {
				for _, h := range healths {
					h.SetManualPause(p)
				}
			},
		}
		srv := hs.Start()
		defer srv.Close()
	}

	// Periodic re-seed keeps the bot population solvent forever: seeding is
	// shortfall-only (top-up below 90% of target), so a healthy population
	// is a no-op while a pump that drained the sell-side depth bot gets its
	// float restored within minutes (top-ups are logged and counted).
	reseedTick := time.NewTicker(reseedEvery)
	defer reseedTick.Stop()
	go reseed(ctx, reseedTick.C, func(ctx context.Context) error { return seed(ctx, cfg, client) }, funding)

	report := time.NewTicker(30 * time.Second)
	defer report.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Print("[run] shutting down, clearing sim quotes...")
			saveAnchors(anchorFile, router)
			for _, s := range schedulers {
				s.Stop(10 * time.Second)
			}
			return nil
		case <-report.C:
			saveAnchors(anchorFile, router)
			anchors := ""
			for _, m := range cfg.Markets {
				if st, ok := router.Snapshot(m.Symbol); ok {
					anchors += fmt.Sprintf(" %s=%.6g", m.Symbol, st.Anchor)
				}
			}
			log.Printf("[run] source=%s%s | %s", router.ActiveSource(), anchors, stats.Summary())
		}
	}
}
