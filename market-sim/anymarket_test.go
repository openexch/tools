package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/openexch/tools/market-sim/oms"
	"github.com/openexch/tools/market-sim/refprice"
)

// bind hands cfg the rules of list as the gateway reports them.
func bind(t *testing.T, cfg *Config, list []MarketSpec) {
	t.Helper()
	var got oms.MarketCatalog
	if err := json.Unmarshal([]byte(gatewayCatalog(list)), &got); err != nil {
		t.Fatal(err)
	}
	if err := cfg.bindRules(got); err != nil {
		t.Fatal(err)
	}
}

// market is one of an exchange's own: the rules a price of decade suggests.
func market(id, base, quote int, symbol string, decade float64) MarketSpec {
	lot := oms.MoneyFromFloat(math.Min(1, 1/(10*decade)))
	return MarketSpec{ID: id, Symbol: symbol, BaseAssetID: base, QuoteAssetID: quote,
		Tick: max(1, oms.MoneyFromFloat(decade/10000)), Lot: lot, MinQuantity: lot, MaxQuantity: oms.MoneyFromFloat(1e6 / decade),
		BandLo: max(1, oms.MoneyFromFloat(decade/100)), BandHi: oms.MoneyFromFloat(decade * 1000),
		MinNotional: oms.MustMoney("5"), MaxNotional: oms.MustMoney("1000000")}
}

// installed is an exchange of these markets, each bot funded with 100,000 of
// the quote in its base asset.
func installed(t *testing.T, list []MarketSpec) Config {
	t.Helper()
	cfg := DefaultConfig()
	var rows []string
	cfg.FaucetMax = map[int]oms.Money{}
	for _, m := range list {
		rows = append(rows, fmt.Sprintf("%d:%s:%d:%d", m.ID, m.Symbol, m.BaseAssetID, m.QuoteAssetID))
		cfg.FaucetMax[m.QuoteAssetID] = oms.MustMoney("1000000")
	}
	for _, m := range list {
		if cfg.FaucetMax[m.BaseAssetID] == 0 {
			cfg.FaucetMax[m.BaseAssetID] = oms.MoneyFromFloat(100000 / math.Sqrt(m.BandLo.Float()*m.BandHi.Float()))
		}
	}
	if err := cfg.SelectMarkets("catalog:" + strings.Join(rows, ",")); err != nil {
		t.Fatal(err)
	}
	if err := cfg.fundFromCaps(); err != nil {
		t.Fatal(err)
	}
	bind(t, &cfg, list)
	return cfg
}

// manyMarkets are n markets against USD, of prices from 0.0001 to 10000.
func manyMarkets(n int) (out []MarketSpec) {
	for i := 1; i <= n; i++ {
		out = append(out, market(i, i, 0, fmt.Sprintf("C%d-USD", i), math.Pow(10, float64(i%9-4))))
	}
	return out
}

// No market is known to the simulator beforehand: each takes its rules from
// the gateway and its order sizes from the funding.
func TestAnyMarketIsTraded(t *testing.T) {
	link, strk := market(1, 1, 0, "LINK-USD", 10), market(2, 2, 0, "STRK-USD", 0.1)
	steady, cross := market(3, 3, 0, "USDT-USD", 1), market(4, 4, 1, "ETH-LINK", 100)
	cfg := installed(t, []MarketSpec{link, strk, steady, cross})
	for i, want := range []struct {
		binance string
		start   string
		steady  bool
	}{{"linkusdt", "31.623", false}, {"strkusdt", "0.31623", false}, {"", "1", true}, {"ethlink", "316.23", false}} {
		m := cfg.Markets[i]
		if m.BinanceSym != want.binance || m.AnchorStart != oms.MustMoney(want.start) || (m.VolPerSec == steadyVol) != want.steady {
			t.Errorf("%s: %q from %s, volatility %g", m.Symbol, m.BinanceSym, m.AnchorStart, m.VolPerSec)
		}
	}
	walks, bands := fallbackWalks(&cfg)
	if len(walks) != 4 || bands[3].Walk != "ETH-LINK" || bands[0].Walk != "LINK" || !bands[2].Steady || bands[0].Steady {
		t.Errorf("walks %+v, bands %+v", walks, bands)
	}
	if u := installed(t, append(manyMarkets(63), market(64, 1, 2, "C1-C2", 1))); u.checkUsers() != nil || u.AllBots()[639] != 900640 {
		t.Error("64 markets do not fit the bots' user ids")
	}
}

// A market Binance has no price for moves by its own walk while the others
// follow theirs; a steady one stays.
func TestMarketWithoutALivePriceMoves(t *testing.T) {
	cfg := installed(t, []MarketSpec{market(1, 1, 0, "BTC-USD", 10000), market(2, 2, 0, "OWN-USD", 1), market(3, 3, 0, "USDT-USD", 1)})
	walks, bands := fallbackWalks(&cfg)
	live := &onePrice{ticks: make(chan refprice.RefTick, 1)}
	live.ticks <- refprice.RefTick{Symbol: "BTC-USD", Mid: 45000}
	router := refprice.NewRouter(live, refprice.NewGBMSource(walks, time.Millisecond), bands)
	router.Grace = 100 * time.Millisecond
	router.Start()
	defer router.Stop()
	if err := router.AwaitLive(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	price := func(s string) float64 { st, _ := router.Snapshot(s); return st.Anchor }
	if price("BTC-USD") != 45000 || price("OWN-USD") == cfg.Markets[1].AnchorStart.Float() || math.Abs(price("USDT-USD")-1) > 0.0001 {
		t.Fatalf("BTC %g, OWN %g, USDT %g", price("BTC-USD"), price("OWN-USD"), price("USDT-USD"))
	}
}

// Fifty markets share the operations budget of the seven: their books stay
// full, also while every price rises at once.
func TestFiftyMarketsShareTheBudget(t *testing.T) {
	const globalOps, warmup, length = 40, 3 * time.Minute, time.Minute
	for name, direction := range map[string]float64{"calm": 0, "rising": 1} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := installed(t, manyMarkets(50))
			for i := range cfg.Markets {
				cfg.Markets[i].AnchorStart = oms.MoneyFromFloat(math.Pow(10, float64((i+1)%9-4)) * (1.2 + float64(i%8)))
			}
			got, x, stats := simulate(t, cfg, globalOps, direction, warmup, length)
			full, samples := 0, 0
			for _, d := range got {
				full, samples = full+d.good, samples+d.samples
				if d.oneSided > 0 {
					t.Errorf("%d samples one-sided", d.oneSided)
				}
			}
			rate := float64(x.ops) / (warmup + length).Seconds()
			t.Logf("%d of %d samples full, %.1f operations a second; %s", full, samples, rate, stats.Summary())
			if full < samples*97/100 || rate > globalOps*1.05 || stats.Fills.Load() == 0 {
				t.Error("the books of fifty markets are not kept")
			}
		})
	}
}
