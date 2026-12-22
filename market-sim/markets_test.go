package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/openexch/tools/market-sim/agents"
	"github.com/openexch/tools/market-sim/feed"
	"github.com/openexch/tools/market-sim/oms"
	"github.com/openexch/tools/market-sim/refprice"
)

const sevenMarkets = "catalog:1:BTC-USD:1:0,2:ETH-USD:2:0,3:SOL-USD:3:0,4:XRP-USD:4:0,5:DOGE-USD:5:0,6:BTC-USDT:1:6,7:ETH-USDT:2:6"
const sevenCaps = "0:1000000,1:5,2:100,3:2000,4:100000,5:1000000,6:1000000"

func installedSeven(t *testing.T) Config {
	t.Helper()
	cfg := DefaultConfig()
	if err := cfg.SelectMarkets(sevenMarkets); err != nil {
		t.Fatal(err)
	}
	var err error
	if cfg.FaucetMax, err = parseFaucetMax(sevenCaps); err != nil {
		t.Fatal(err)
	}
	if err := cfg.checkCatalogCaps(); err != nil {
		t.Fatal(err)
	}
	cfg.FaucetInterval = -1
	return cfg
}

// The table, field by field.
func TestMarketTable(t *testing.T) {
	want := []string{
		"1 BTC-USD 1/0 0.01 0.00001 1000 1000000 9000",
		"2 ETH-USD 2/0 0.01 0.0001 50 50000 9000",
		"3 SOL-USD 3/0 0.01 0.001 1 5000 90000",
		"4 XRP-USD 4/0 0.0001 0.1 0.01 100 9000000",
		"5 DOGE-USD 5/0 0.00001 1 0.001 10 9000000",
		"6 BTC-USDT 1/6 0.01 0.00001 1000 1000000 9000",
		"7 ETH-USDT 2/6 0.01 0.0001 50 50000 9000",
	}
	short := func(m oms.Money) string { return strings.TrimSuffix(strings.TrimRight(m.String(), "0"), ".") }
	markets := DefaultMarkets()
	if len(markets) != len(want) {
		t.Fatalf("%d markets", len(markets))
	}
	for i, m := range markets {
		got := fmt.Sprintf("%d %s %d/%d %s %s %s %s %s", m.ID, m.Symbol, m.BaseAssetID, m.QuoteAssetID,
			short(m.Tick), short(m.Lot), short(m.BandLo), short(m.BandHi), short(m.MaxQuantity))
		if got != want[i] {
			t.Errorf("got  %s\nwant %s", got, want[i])
		}
	}
	if maxNotional != oms.MustMoney("9000000") {
		t.Errorf("maximum notional %s", maxNotional)
	}
}

func TestSevenMarketUsersDoNotCollide(t *testing.T) {
	cfg := installedSeven(t)
	cfg.StabilizerEnabled = true
	if err := cfg.checkUsers(); err != nil {
		t.Fatal(err)
	}
	if bots := cfg.AllBots(); len(bots) != 70 || bots[0] != 900001 || bots[69] != 900070 {
		t.Fatalf("bots %v", bots)
	}
	cfg.CanaryBot = cfg.StabilizerBot(6)
	if cfg.checkUsers() == nil {
		t.Fatal("accepted a canary that is also a stabilizer")
	}
	cfg = installedSeven(t)
	cfg.BotsPerMarket = 200
	if cfg.checkUsers() == nil {
		t.Fatal("accepted a canary inside the bot pool")
	}
}

func TestCapsNameEveryDistinctAssetOnce(t *testing.T) {
	for _, bad := range []string{
		strings.TrimSuffix(sevenCaps, ",6:1000000"),
		strings.Replace(sevenCaps, "6:1000000", "6:5", 1),
		strings.Replace(sevenCaps, "6:1000000", "7:1000000", 1),
		sevenCaps + ",7:5",
	} {
		cfg := installedSeven(t)
		cfg.FaucetMax, _ = parseFaucetMax(bad)
		if cfg.checkCatalogCaps() == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// gatewayCatalog is the /markets answer that matches cfg.
func gatewayCatalog(cfg Config) string {
	var markets, assets []string
	seen := map[int]bool{}
	asset := func(id int, code string) {
		if !seen[id] {
			seen[id] = true
			assets = append(assets, fmt.Sprintf(`{"assetId":"%d","code":"%s","scale":8}`, id, code))
		}
	}
	for _, m := range cfg.Markets {
		base, quote := m.Codes()
		asset(m.BaseAssetID, base)
		asset(m.QuoteAssetID, quote)
		markets = append(markets, fmt.Sprintf(`{"marketId":"%d","symbol":"%s","baseAsset":"%s","quoteAsset":"%s","baseAssetId":"%d","quoteAssetId":"%d",
"tickSize":"%s","lotSize":"%s","minPrice":"%s","maxPrice":"%s","minQuantity":"%s","maxQuantity":"%s","minNotional":"0","maxNotional":"9000000"}`,
			m.ID, m.Symbol, base, quote, m.BaseAssetID, m.QuoteAssetID, m.Tick, m.Lot, m.BandLo, m.BandHi, m.Lot, m.MaxQuantity))
	}
	return `{"configVersion":1,"markets":[` + strings.Join(markets, ",") + `],"assets":[` + strings.Join(assets, ",") + `]}`
}

// Every bot is funded in its own market's base and quote; BTC-USD and BTC-USDT
// share only the base.
func TestSevenMarketFunding(t *testing.T) {
	cfg := installedSeven(t)
	catalog := gatewayCatalog(cfg)
	var mu sync.Mutex
	paid := map[int64]map[int]oms.Money{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		user, _ := strconv.ParseInt(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer dev:"), 10, 64)
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v2/markets":
			io.WriteString(w, catalog)
		case "GET /api/v2/balances":
			io.WriteString(w, `{"assets":[]}`)
		case "POST /api/v2/balances/deposit":
			var req oms.DepositResponse
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
			}
			if paid[user] == nil {
				paid[user] = map[int]oms.Money{}
			}
			paid[user][int(req.AssetID)] += req.Amount
			json.NewEncoder(w).Encode(req)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()
	client := oms.NewClient(srv.URL, oms.DevAuth{})
	client.SetIdempotencyWindow(time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := seed(ctx, &cfg, client); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paid) != 71 {
		t.Fatalf("%d users funded", len(paid))
	}
	for i, m := range cfg.Markets {
		for j, bot := range cfg.Bots(i) {
			mult := oms.Money(1)
			if j == 7 || j == 8 {
				mult = 3
			}
			if got := paid[bot]; len(got) != 2 || got[m.BaseAssetID] != m.BaseFloat*mult || got[m.QuoteAssetID] != cfg.USDFloat*mult {
				t.Errorf("%s bot %d got %v", m.Symbol, bot, got)
			}
		}
	}
	if got := paid[cfg.CanaryBot]; len(got) != 1 || got[6] != cfg.USDFloat {
		t.Errorf("the canary of %s got %v", cfg.CanaryMarket().Symbol, got)
	}
}

type sentOrder struct {
	Side     string    `json:"side"`
	Price    oms.Money `json:"price"`
	Quantity oms.Money `json:"quantity"`
}

// orderSink is a gateway that accepts every order and records it.
type orderSink struct {
	mu     sync.Mutex
	ids    int
	orders []sentOrder
}

func (s *orderSink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Method == "POST" && r.URL.Path == "/api/v2/orders" {
		var o sentOrder
		if err := json.NewDecoder(r.Body).Decode(&o); err != nil {
			w.WriteHeader(400)
			return
		}
		s.orders = append(s.orders, o)
		s.ids++
		fmt.Fprintf(w, `{"orderId":"%d","status":"PENDING_NEW"}`, s.ids)
		return
	}
	io.WriteString(w, `{"orders":[]}`)
}

func (s *orderSink) take() []sentOrder {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.orders
	s.orders = nil
	return out
}

// marketFeed serves one book snapshot of n levels a side, one step apart.
func marketFeed(t *testing.T, id int, mid, step oms.Money, n int) *feed.Client {
	t.Helper()
	side := func(dir oms.Money) string {
		var levels []string
		for i := 1; i <= n; i++ {
			levels = append(levels, fmt.Sprintf(`{"price":"%s","quantity":"1","orderCount":1}`, mid+dir*oms.Money(i)*step))
		}
		return "[" + strings.Join(levels, ",") + "]"
	}
	frame := fmt.Sprintf(`{"type":"BOOK_SNAPSHOT","marketId":%d,"bids":%s,"asks":%s,"bookVersion":1,"timestamp":1}`, id, side(-1), side(1))
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		c.ReadMessage() // subscribe
		c.WriteMessage(websocket.TextMessage, []byte(frame))
		c.ReadMessage()
	}))
	t.Cleanup(srv.Close)
	f := feed.NewClient("ws"+strings.TrimPrefix(srv.URL, "http"), []int{id})
	f.Start()
	t.Cleanup(f.Stop)
	for i := 0; len(f.View(id).Bids) != n; i++ {
		if i == 300 {
			t.Fatalf("no book: %+v", f.View(id))
		}
		time.Sleep(10 * time.Millisecond)
	}
	return f
}

// Every order of every agent, at every market's price scale: whole ticks inside
// the band, whole lots inside the quantity bounds, and the ladder spaced by
// about 1.5 basis points.
func TestAgentOrdersFitTheMarket(t *testing.T) {
	prices := map[string]float64{"BTC": 45339, "ETH": 2512.37, "SOL": 101.13, "XRP": 1.4321, "DOGE": 0.07391}
	for _, m := range DefaultMarkets() {
		t.Run(m.Symbol, func(t *testing.T) {
			base, _ := m.Codes()
			price := prices[base]
			sink := &orderSink{}
			srv := httptest.NewServer(sink)
			defer srv.Close()
			client := oms.NewClient(srv.URL, oms.DevAuth{})
			client.SetIdempotencyWindow(time.Minute)
			router := refprice.NewRouter(nil, refprice.NewGBMSource(nil, 0), []refprice.MarketBand{{
				Symbol: m.Symbol, AnchorStart: price, BandLo: m.BandLo.Float(), BandHi: m.BandHi.Float(), MarginPct: 15}})
			mid := oms.MoneyFromFloat(price)
			step := oms.MoneyFromFloat(price * 0.00015).RoundToTick(m.Tick)
			params := agents.MarketParams{ID: m.ID, Symbol: m.Symbol, Tick: m.Tick, Lot: m.Lot, MaxQuantity: m.MaxQuantity,
				BandLo: m.BandLo, BandHi: m.BandHi, MinQty: m.MinQty, MaxQty: m.MaxQty, BaseFloat: m.BaseFloat.Float(), BaseAssetID: m.BaseAssetID}
			env := agents.Env{Client: client, Router: router, Stats: agents.NewStats(),
				Feed: marketFeed(t, m.ID, mid, step, 17), Governor: agents.NewGovernor(1e6, []int{m.ID}, 1e6, 1e6, time.Now)}
			ctx := context.Background()

			check := func(who string, orders []sentOrder) {
				t.Helper()
				if len(orders) == 0 {
					t.Errorf("%s sent nothing", who)
				}
				for _, o := range orders {
					if o.Price%m.Tick != 0 || o.Price < m.BandLo || o.Price > m.BandHi {
						t.Errorf("%s price %s", who, o.Price)
					}
					if o.Quantity%m.Lot != 0 || o.Quantity < m.Lot || o.Quantity > m.MaxQuantity {
						t.Errorf("%s quantity %s", who, o.Quantity)
					}
					if off := math.Abs(o.Price.Float()/price - 1); off > 0.012 {
						t.Errorf("%s price %s is %.2f%% from %g", who, o.Price, off*100, price)
					}
				}
			}

			for _, side := range []string{"BUY", "SELL"} {
				d := agents.NewDepth(1, side, params, env)
				var ladder []sentOrder
				for i := 0; i < 4; i++ {
					d.Step(ctx)
					ladder = append(ladder, sink.take()...)
				}
				check("depth", ladder)
				if len(ladder) != d.Levels {
					t.Fatalf("%s ladder of %d rungs", side, len(ladder))
				}
				gap := ladder[1].Price - ladder[0].Price
				if side == "BUY" {
					gap = -gap
				}
				bps := gap.Float() / price * 1e4
				if gap%m.Tick != 0 || bps < 1 || bps > 2 {
					t.Errorf("%s rungs are %s apart (%.2f bps)", side, gap, bps)
				}
				for i := 2; i < len(ladder); i++ {
					if d := ladder[i].Price - ladder[i-1].Price; d != gap && d != -gap {
						t.Errorf("uneven rungs: %s then %s", ladder[i-1].Price, ladder[i].Price)
					}
				}
			}

			maker := agents.NewMaker(2, params, env)
			maker.Step(ctx)
			check("maker", sink.take())
			noise := agents.NewNoise(3, params, env)
			for i := 0; i < 20; i++ {
				noise.Step(ctx)
			}
			check("noise", sink.take())
			taker := agents.NewTaker(4, params, env)
			for i := 0; i < 20; i++ {
				taker.Tick(ctx, time.Hour)
			}
			check("taker", sink.take())
			agents.NewStabilizer(5, params, env).Step(ctx)
			check("stabilizer", sink.take())
		})
	}
}

// No agent opens an order while the live price is outside the band margin.
func TestAgentsPauseOutsideTheMargin(t *testing.T) {
	m := DefaultMarkets()[0]
	sink := &orderSink{}
	srv := httptest.NewServer(sink)
	defer srv.Close()
	client := oms.NewClient(srv.URL, oms.DevAuth{})
	client.SetIdempotencyWindow(time.Minute)
	live := &onePrice{ticks: make(chan refprice.RefTick, 1)}
	live.ticks <- refprice.RefTick{Symbol: m.Symbol, Mid: 900000}
	router := refprice.NewRouter(live, refprice.NewGBMSource(nil, 0), []refprice.MarketBand{{
		Symbol: m.Symbol, AnchorStart: 100000, BandLo: 1000, BandHi: 1000000, MarginPct: 15}})
	router.Start()
	defer router.Stop()
	if err := router.AwaitLive(context.Background()); err != nil {
		t.Fatal(err)
	}
	params := agents.MarketParams{ID: m.ID, Symbol: m.Symbol, Tick: m.Tick, Lot: m.Lot, MaxQuantity: m.MaxQuantity,
		BandLo: m.BandLo, BandHi: m.BandHi, MinQty: m.MinQty, MaxQty: m.MaxQty}
	env := agents.Env{Client: client, Router: router, Stats: agents.NewStats(),
		Feed: marketFeed(t, m.ID, oms.MustMoney("100000"), oms.MustMoney("15"), 10), Governor: agents.NewGovernor(1e6, []int{m.ID}, 1e6, 1e6, time.Now)}
	ctx := context.Background()
	noise, taker := agents.NewNoise(3, params, env), agents.NewTaker(4, params, env)
	agents.NewDepth(1, "BUY", params, env).Step(ctx)
	agents.NewMaker(2, params, env).Step(ctx)
	agents.NewStabilizer(5, params, env).Step(ctx)
	for i := 0; i < 20; i++ {
		noise.Step(ctx)
		taker.Tick(ctx, time.Hour)
	}
	if got := sink.take(); len(got) != 0 {
		t.Fatalf("%d orders sent, first %+v", len(got), got[0])
	}
}

type onePrice struct{ ticks chan refprice.RefTick }

func (o *onePrice) Name() string                   { return "live" }
func (o *onePrice) Ticks() <-chan refprice.RefTick { return o.ticks }
func (o *onePrice) Healthy() bool                  { return true }
func (o *onePrice) Start()                         {}
func (o *onePrice) Stop()                          {}

// The interface version belongs to the market table: raise it with the table.
func TestCatalogInterfaceVersion(t *testing.T) {
	if v := describeBuild().Provides["market-sim-catalog"]; v != 2 {
		t.Fatalf("market-sim-catalog %d", v)
	}
}

// Markets on the same base asset follow one fallback walk.
func TestFallbackWalksArePerBaseAsset(t *testing.T) {
	cfg := installedSeven(t)
	walks, bands := fallbackWalks(&cfg)
	vol := map[string]float64{}
	for _, w := range walks {
		vol[w.Symbol] = w.VolPerSec
	}
	want := map[string]float64{"BTC": 0.00009, "ETH": 0.000125, "SOL": 0.00016, "XRP": 0.000145, "DOGE": 0.00017}
	if len(walks) != len(want) || !reflect.DeepEqual(vol, want) {
		t.Fatalf("walks %+v", walks)
	}
	for _, b := range bands {
		if base, _, _ := strings.Cut(b.Symbol, "-"); b.Walk != base {
			t.Errorf("%s follows %q", b.Symbol, b.Walk)
		}
	}
}
