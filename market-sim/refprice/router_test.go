package refprice

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// fakeSource is a source driven by the test.
type fakeSource struct {
	name  string
	ticks chan RefTick
}

func (f *fakeSource) Name() string          { return f.name }
func (f *fakeSource) Ticks() <-chan RefTick { return f.ticks }
func (f *fakeSource) Healthy() bool         { return true }
func (f *fakeSource) Start()                {}
func (f *fakeSource) Stop()                 {}

func btcBand(symbol string) MarketBand {
	return MarketBand{Symbol: symbol, AnchorStart: 100000, BandLo: 1000, BandHi: 1000000, MarginPct: 15}
}

func testRouter(bands ...MarketBand) (*Router, *fakeSource) {
	live := &fakeSource{name: "live", ticks: make(chan RefTick, 16)}
	return NewRouter(live, &fakeSource{name: "gbm", ticks: make(chan RefTick, 16)}, bands), live
}

func (r *Router) at(t *testing.T, symbol string) MarketState {
	t.Helper()
	s, ok := r.Snapshot(symbol)
	if !ok {
		t.Fatalf("no market %s", symbol)
	}
	return s
}

// The margin is a share of each edge: today's BTC price is inside it.
func TestBandMarginIsRelativeToEachEdge(t *testing.T) {
	r, _ := testRouter(btcBand("BTC-USD"))
	s := r.statuses["BTC-USD"]
	if math.Abs(s.bandLo-1150) > 1e-6 || math.Abs(s.bandHi-850000) > 1e-6 {
		t.Fatalf("margin band %g..%g", s.bandLo, s.bandHi)
	}
	r.consume("live", RefTick{Symbol: "BTC-USD", Mid: 45339})
	if got := r.at(t, "BTC-USD"); got.Anchor != 45339 || got.OutOfBand {
		t.Fatalf("%+v", got)
	}
}

// The first live price is the reference price at once, before AwaitLive lets
// the first order out, and it replaces a restored one.
func TestFirstLivePriceIsTakenAtOnce(t *testing.T) {
	r, live := testRouter(btcBand("BTC-USD"), btcBand("BTC-USDT"))
	r.SetAnchor("BTC-USDT", 90000)
	r.Start()
	defer r.Stop()
	done := make(chan error, 1)
	go func() { done <- r.AwaitLive(context.Background()) }()
	live.ticks <- RefTick{Symbol: "BTC-USD", Mid: 45339}
	select {
	case <-done:
		t.Fatal("released while a market had no live price")
	case <-time.After(150 * time.Millisecond):
	}
	live.ticks <- RefTick{Symbol: "BTC-USDT", Mid: 45340}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not released")
	}
	if a, b := r.at(t, "BTC-USD").Anchor, r.at(t, "BTC-USDT").Anchor; a != 45339 || b != 45340 {
		t.Fatalf("reference prices %g and %g", a, b)
	}
}

func TestAwaitLiveEndsWithTheGrace(t *testing.T) {
	r, _ := testRouter(btcBand("BTC-USD"))
	r.Grace = 50 * time.Millisecond
	r.Start()
	defer r.Stop()
	if err := r.AwaitLive(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := r.at(t, "BTC-USD").Anchor; got != 100000 {
		t.Fatalf("start value %g", got)
	}
	// Orders may be out now, so a late first price is approached under the caps.
	r.consume("live", RefTick{Symbol: "BTC-USD", Mid: 45339})
	if got := r.at(t, "BTC-USD").Anchor; got < 99000 {
		t.Fatalf("a late first price moved the reference to %g", got)
	}
}

func TestAwaitLiveStopsWithTheContext(t *testing.T) {
	r, _ := testRouter(btcBand("BTC-USD"))
	r.Start()
	defer r.Stop()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := r.AwaitLive(ctx); err == nil {
		t.Fatal("no error")
	}
}

// Under a healthy live source the reference price equals the live mid. After
// an outage it returns to it, no further than the move caps allow.
func TestOutageAndCappedReturn(t *testing.T) {
	r, _ := testRouter(btcBand("BTC-USD"))
	tick := func(from string, tk RefTick) float64 {
		tk.Symbol = "BTC-USD"
		r.consume(from, tk)
		return r.at(t, "BTC-USD").Anchor
	}
	tick("live", RefTick{Mid: 45339})
	r.release(false)
	if got := tick("live", RefTick{Mid: 45400}); got != 45400 {
		t.Fatalf("live mid 45400, reference %g", got)
	}

	r.mu.Lock()
	r.activate("gbm")
	r.mu.Unlock()
	if got := tick("live", RefTick{Mid: 45500}); got != 45400 {
		t.Fatalf("an inactive source moved the reference to %g", got)
	}
	last := tick("gbm", RefTick{LogReturn: 0.001})
	if math.Abs(last-45400*math.Exp(0.001)) > 1e-6 {
		t.Fatalf("the fallback did not continue from the last price: %g", last)
	}

	r.mu.Lock()
	r.activate("live")
	r.statuses["BTC-USD"].history = nil
	r.mu.Unlock()
	first := tick("live", RefTick{Mid: 60000})
	if step := math.Log(first / last); step <= 0 || step > r.MaxTickMove+1e-12 {
		t.Fatalf("one tick moved the reference by %g", step)
	}
	var got float64
	for i := 0; i < 100; i++ {
		got = tick("live", RefTick{Mid: 60000})
	}
	if move := math.Log(got / last); math.Abs(move-r.MaxMove60s) > 1e-9 {
		t.Fatalf("moved %g inside a minute, want the cap %g", move, r.MaxMove60s)
	}
	// The minute passes: the way back goes on, and ends on the live mid.
	for i := 0; i < 20 && got != 60000; i++ {
		s := r.statuses["BTC-USD"]
		for j := range s.history {
			s.history[j].t = s.history[j].t.Add(-2 * time.Minute)
		}
		for j := 0; j < 10; j++ {
			got = tick("live", RefTick{Mid: 60000})
		}
	}
	if got != 60000 {
		t.Fatalf("the reference ended at %g", got)
	}
}

// A live price outside the margin is not followed: the market is marked, keeps
// its last price, and goes on when the live price is back.
func TestLivePriceOutsideTheMargin(t *testing.T) {
	r, _ := testRouter(btcBand("BTC-USD"))
	mid := func(m float64) MarketState {
		r.consume("live", RefTick{Symbol: "BTC-USD", Mid: m})
		return r.at(t, "BTC-USD")
	}
	mid(849000)
	r.release(false)
	if got := mid(860000); !got.OutOfBand || got.Anchor != 849000 {
		t.Fatalf("outside: %+v", got)
	}
	if got := mid(849500); got.OutOfBand || got.Anchor != 849500 {
		t.Fatalf("back inside: %+v", got)
	}
	// Outside from the start: no order went out, so the first price inside is
	// taken at once.
	r, _ = testRouter(btcBand("BTC-USD"))
	mid(900)
	if !r.release(false) || !r.at(t, "BTC-USD").OutOfBand {
		t.Fatal("an out-of-band start is not reported")
	}
	if got := mid(1200); got.OutOfBand || got.Anchor != 1200 {
		t.Fatalf("first price inside: %+v", got)
	}
}

func TestRestoredPriceOutsideTheMarginIsIgnored(t *testing.T) {
	r, _ := testRouter(btcBand("BTC-USD"))
	for _, bad := range []float64{0, -1, 900, 900000, math.NaN()} {
		r.SetAnchor("BTC-USD", bad)
		if got := r.at(t, "BTC-USD").Anchor; got != 100000 {
			t.Fatalf("restored %g gave %g", bad, got)
		}
	}
}

// Regimes bend the fallback walk only.
func TestRegimesRunOnlyOnTheFallback(t *testing.T) {
	for _, mode := range []string{"live", "gbm"} {
		r, _ := testRouter(btcBand("BTC-USD"))
		r.consume("live", RefTick{Symbol: "BTC-USD", Mid: 45339})
		r.release(false)
		r.SetMode(mode)
		reg := r.statuses["BTC-USD"].regime
		reg.state, reg.drift, reg.until = regimePump, 0.0007, time.Now().Add(time.Hour)
		r.Start()
		time.Sleep(700 * time.Millisecond)
		r.Stop()
		got := r.at(t, "BTC-USD")
		if bent := got.Anchor != 45339 || got.Drift != 0; bent != (mode == "gbm") {
			t.Fatalf("mode %s: %+v", mode, got)
		}
	}
}

// Two markets on one Binance symbol both get the price, over one connection a
// stream.
func TestBinanceMarketsShareASymbol(t *testing.T) {
	paths, quit := make(chan string, 16), make(chan struct{})
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		paths <- r.URL.Path
		if strings.HasSuffix(r.URL.Path, "@bookTicker") {
			c.WriteMessage(websocket.TextMessage, []byte(`{"s":"BTCUSDT","b":"45338.00","B":"1","a":"45340.00","A":"2"}`))
		}
		<-quit
	}))
	defer srv.Close()
	src := NewBinanceSource("ws"+strings.TrimPrefix(srv.URL, "http"),
		[]BinanceMarket{{Symbol: "BTC-USD", BinanceSym: "btcusdt"}, {Symbol: "BTC-USDT", BinanceSym: "btcusdt"}})
	src.Start()
	got := map[string]float64{}
	for len(got) < 2 {
		select {
		case tk := <-src.Ticks():
			got[tk.Symbol] = tk.Mid
		case <-time.After(5 * time.Second):
			t.Fatalf("prices %v", got)
		}
	}
	if got["BTC-USD"] != 45339 || got["BTC-USDT"] != 45339 {
		t.Fatalf("prices %v", got)
	}
	<-paths
	<-paths
	select {
	case p := <-paths:
		t.Fatalf("a third connection: %s", p)
	case <-time.After(200 * time.Millisecond):
	}
	close(quit)
	src.Stop()
}
