package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openexch/tools/market-sim/agents"
	"github.com/openexch/tools/market-sim/feed"
	"github.com/openexch/tools/market-sim/oms"
	"github.com/openexch/tools/market-sim/refprice"
)

// memExchange is a small matching exchange behind the simulator's HTTP client:
// price-time priority, limit orders GTC and IOC. It has no socket and no
// goroutine: the client's transport calls it directly.
type memExchange struct {
	t      *testing.T
	nextID int
	books  map[int]*memBook
	orders map[string]*memOrder // open orders
	held   map[[2]int64]oms.Money
	base   map[int]int // market -> base asset
	start  map[int]oms.Money
	fills  func(market int, o oms.OrderResponse)
	ops    int
}

type memOrder struct {
	id     string
	user   int64
	market int
	buy    bool
	price  oms.Money
	left   oms.Money
}

type memBook struct {
	bids, asks []*memOrder // best first, oldest first within a price
	view       *feed.BookView
}

func (b *memBook) side(buy bool) *[]*memOrder {
	b.view = nil
	if buy {
		return &b.bids
	}
	return &b.asks
}

func (x *memExchange) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	x.serve(w, r)
	return w.Result(), nil
}

func (x *memExchange) serve(w http.ResponseWriter, r *http.Request) {
	user, _ := strconv.ParseInt(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer dev:"), 10, 64)
	path := strings.TrimPrefix(r.URL.Path, "/api/v2")
	switch {
	case r.Method == "GET" && path == "/orders":
		open := []oms.OrderResponse{}
		for _, o := range x.orders {
			if o.user == user {
				open = append(open, oms.OrderResponse{OrderID: o.id, MarketID: oms.ID(o.market), Status: "NEW"})
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"orders": open})
	case r.Method == "GET" && path == "/balances":
		var assets []string
		for asset, float := range x.start {
			assets = append(assets, fmt.Sprintf(`{"assetId":"%d","total":"%s"}`, asset, float+x.held[[2]int64{user, int64(asset)}]))
		}
		fmt.Fprintf(w, `{"assets":[%s]}`, strings.Join(assets, ","))
	case r.Method == "POST" && path == "/orders":
		x.ops++
		var req struct {
			MarketID    oms.ID    `json:"marketId"`
			Side        string    `json:"side"`
			TimeInForce string    `json:"timeInForce"`
			Price       oms.Money `json:"price"`
			Quantity    oms.Money `json:"quantity"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			x.t.Errorf("order: %v", err)
		}
		x.nextID++
		o := &memOrder{id: strconv.Itoa(x.nextID), user: user, market: int(req.MarketID), buy: req.Side == "BUY", price: req.Price, left: req.Quantity}
		x.match(o)
		if o.left > 0 && req.TimeInForce == "GTC" {
			x.rest(o)
		}
		fmt.Fprintf(w, `{"orderId":"%s","status":"PENDING_NEW"}`, o.id)
	case r.Method == "DELETE":
		x.ops++
		o := x.orders[strings.TrimPrefix(path, "/orders/")]
		if o == nil {
			w.WriteHeader(404)
			fmt.Fprint(w, `{"error":"not found","code":"NOT_FOUND","keyFinal":true}`)
			return
		}
		side := x.books[o.market].side(o.buy)
		for i := range *side {
			if (*side)[i] == o {
				*side = append((*side)[:i], (*side)[i+1:]...)
				break
			}
		}
		delete(x.orders, o.id)
		fmt.Fprintf(w, `{"orderId":"%s","status":"PENDING_CANCEL"}`, o.id)
	default:
		x.t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		w.WriteHeader(404)
	}
}

func (x *memExchange) match(o *memOrder) {
	b := x.books[o.market]
	other := b.side(!o.buy)
	for o.left > 0 && len(*other) > 0 {
		m := (*other)[0]
		if o.buy && m.price > o.price || !o.buy && m.price < o.price {
			break
		}
		qty := min(o.left, m.left)
		o.left -= qty
		m.left -= qty
		signed := qty
		if !o.buy {
			signed = -qty
		}
		x.held[[2]int64{o.user, int64(x.base[o.market])}] += signed
		x.held[[2]int64{m.user, int64(x.base[o.market])}] -= signed
		if m.left == 0 {
			*other = (*other)[1:]
			delete(x.orders, m.id)
			x.fills(m.market, oms.OrderResponse{OrderID: m.id, UserID: m.user, Status: "FILLED"})
		}
	}
	if o.left == 0 {
		x.fills(o.market, oms.OrderResponse{OrderID: o.id, UserID: o.user, Status: "FILLED"})
	}
}

func (x *memExchange) rest(o *memOrder) {
	side := x.books[o.market].side(o.buy)
	i := sort.Search(len(*side), func(i int) bool {
		if o.buy {
			return (*side)[i].price < o.price
		}
		return (*side)[i].price > o.price
	})
	*side = append(*side, nil)
	copy((*side)[i+1:], (*side)[i:])
	(*side)[i] = o
	x.orders[o.id] = o
}

// View shows the best 20 levels a side, as the market feed does.
func (x *memExchange) View(market int) feed.BookView {
	b := x.books[market]
	if b.view != nil {
		return *b.view
	}
	levels := func(side []*memOrder) (out []feed.Level, qty float64) {
		for _, o := range side {
			if p := o.price.Float(); len(out) == 0 || out[len(out)-1].Price != p {
				if len(out) == 20 {
					break
				}
				out = append(out, feed.Level{Price: p})
			}
			out[len(out)-1].Quantity += o.left.Float()
			qty += o.left.Float()
		}
		return out, qty
	}
	v := feed.BookView{MarketID: market}
	var bidQty, askQty float64
	v.Bids, bidQty = levels(b.bids)
	v.Asks, askQty = levels(b.asks)
	if len(v.Bids) > 0 {
		v.BestBid = v.Bids[0].Price
	}
	if len(v.Asks) > 0 {
		v.BestAsk = v.Asks[0].Price
	}
	if bidQty+askQty > 0 {
		v.Imbalance = (bidQty - askQty) / (bidQty + askQty)
	}
	b.view = &v
	return v
}

// pricePath is a reference price per market: a random walk at the market's own
// volatility plus, for direction +1 or -1, the largest artificial event
// (0.5%) at its highest speed (30 s), again every 120 s, on all markets at once.
type pricePath struct {
	direction float64
	log       map[string]float64
	drift     float64
}

func (p *pricePath) advance(cfg *Config, elapsed, dt time.Duration) {
	p.drift = 0
	if elapsed%(120*time.Second) < 30*time.Second {
		p.drift = p.direction * 0.005 / 30
	}
	for _, m := range cfg.Markets {
		p.log[m.Symbol] += m.VolPerSec*math.Sqrt(dt.Seconds())*rand.NormFloat64() + p.drift*dt.Seconds()
	}
}

func (p *pricePath) Snapshot(symbol string) (refprice.MarketState, bool) {
	return refprice.MarketState{Symbol: symbol, Anchor: math.Exp(p.log[symbol]), Drift: p.drift}, true
}

// marketDepth is what a viewer of one market saw over the samples.
type marketDepth struct {
	samples, good           int // good: at least 15 levels on both sides
	minBids, minAsks        int
	sumBids, sumAsks        int
	maxSpreadBps, sumSpread float64
	oneSided                int
}

// simulate runs the simulator's own agents, schedulers and governor on a
// virtual clock: warmup, then one sample of every book a second.
func simulate(t *testing.T, cfg Config, globalOps, direction float64, warmup, length time.Duration) (map[string]*marketDepth, *memExchange, *agents.Stats) {
	t.Helper()
	now := time.Now()
	begin := now
	clock := func() time.Time { return now }
	path := &pricePath{direction: direction, log: map[string]float64{}}
	x := &memExchange{t: t, books: map[int]*memBook{}, orders: map[string]*memOrder{}, held: map[[2]int64]oms.Money{},
		base: map[int]int{}, start: map[int]oms.Money{}}
	client := oms.NewClient("http://exchange.test", oms.DevAuth{})
	client.HTTP = &http.Client{Transport: x}
	client.SetIdempotencyWindow(time.Hour)
	stats := agents.NewStats()
	governor := newGovernor(&cfg, globalOps, clock)
	schedulers := map[int]*agents.Scheduler{}
	out := map[string]*marketDepth{}
	for i, m := range cfg.Markets {
		path.log[m.Symbol] = math.Log(m.AnchorStart.Float())
		x.books[m.ID] = &memBook{}
		x.base[m.ID], x.start[m.BaseAssetID] = m.BaseAssetID, m.BaseFloat
		schedulers[m.ID] = newPopulation(&cfg, i, agents.Env{Client: client, Router: path, Feed: x,
			Governor: governor, Stats: stats, Health: &agents.MarketHealth{Symbol: m.Symbol}, Now: clock})
		out[m.Symbol] = &marketDepth{minBids: 99, minAsks: 99}
	}
	x.fills = func(market int, o oms.OrderResponse) {
		select {
		case schedulers[market].Fills <- o:
		default:
		}
	}
	// Quotes a previous run left behind, 6% away: nobody tracks them.
	for _, m := range cfg.Markets {
		for _, d := range schedulers[m.ID].Depth {
			for k, side := range []float64{-1, 1} {
				if buy := side < 0; buy == (d.Side == "BUY") {
					x.rest(&memOrder{id: fmt.Sprintf("old-%s-%d", m.Symbol, k), user: d.Bot, market: m.ID, buy: buy,
						price: oms.Money(float64(m.AnchorStart) * (1 + side*0.06)), left: m.Lot})
				}
			}
		}
	}
	ctx := context.Background()
	for now.Sub(begin) < warmup+length {
		now = now.Add(agents.TickInterval)
		path.advance(&cfg, now.Sub(begin), agents.TickInterval)
		for _, m := range cfg.Markets {
			schedulers[m.ID].Step(ctx, now)
		}
		if now.Sub(begin) <= warmup || now.Sub(begin)%time.Second != 0 {
			continue
		}
		for _, m := range cfg.Markets {
			v, d := x.View(m.ID), out[m.Symbol]
			d.samples++
			bids, asks := len(v.Bids), len(v.Asks)
			if bids >= 15 && asks >= 15 {
				d.good++
			}
			d.minBids, d.minAsks = min(d.minBids, bids), min(d.minAsks, asks)
			d.sumBids, d.sumAsks = d.sumBids+bids, d.sumAsks+asks
			if bids == 0 || asks == 0 {
				d.oneSided++
				continue
			}
			spread := (v.BestAsk - v.BestBid) / (v.BestAsk + v.BestBid) * 2e4
			d.sumSpread += spread
			d.maxSpreadBps = math.Max(d.maxSpreadBps, spread)
		}
	}
	return out, x, stats
}

// Seven markets on 40 operations a second keep a full, tight book on both
// sides, whatever the price does.
func TestBooksStayFullOnTheInstalledBudget(t *testing.T) {
	const globalOps, warmup, length = 40, 2 * time.Minute, 10 * time.Minute
	cfg := installedSeven(t)
	bind(t, &cfg, DefaultMarkets())
	for i, m := range DefaultMarkets() {
		cfg.Markets[i].AnchorStart = m.AnchorStart // a price of the day, not the middle of the range
	}
	for name, direction := range map[string]float64{"rising": 1, "falling": -1, "calm": 0} {
		t.Run(name, func(t *testing.T) {
			got, x, stats := simulate(t, cfg, globalOps, direction, warmup, length)
			for _, m := range cfg.Markets {
				d := got[m.Symbol]
				n := float64(d.samples)
				t.Logf("%-9s full %5.1f%%  bids min %2d avg %4.1f  asks min %2d avg %4.1f  spread avg %4.1f max %5.1f bps  one-sided %d", m.Symbol,
					100*float64(d.good)/n, d.minBids, float64(d.sumBids)/n, d.minAsks, float64(d.sumAsks)/n, d.sumSpread/n, d.maxSpreadBps, d.oneSided)
				if float64(d.good) < 0.99*n {
					t.Errorf("%s shows 15 levels on both sides in only %.1f%% of %d samples", m.Symbol, 100*float64(d.good)/n, d.samples)
				}
				if d.oneSided > 0 || d.maxSpreadBps >= 30 {
					t.Errorf("%s spread reached %.1f bps, %d samples one-sided", m.Symbol, d.maxSpreadBps, d.oneSided)
				}
			}
			for id := range x.orders {
				if strings.HasPrefix(id, "old-") {
					t.Errorf("order %s of a previous run is still in the book", id)
				}
			}
			rate := float64(x.ops) / (warmup + length).Seconds()
			t.Logf("%.1f operations a second; %s", rate, stats.Summary())
			if rate > globalOps*1.05 {
				t.Errorf("%.1f operations a second on a budget of %d", rate, globalOps)
			}
			if stats.Fills.Load() == 0 {
				t.Error("nothing traded")
			}
		})
	}
}
