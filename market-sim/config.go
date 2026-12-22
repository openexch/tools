package main

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openexch/tools/market-sim/oms"
)

// MarketSpec carries per-market engine constraints and sim tuning. The engine
// constraints mirror the core's market config: an installed catalog is refused
// unless GET /api/v2/markets reports exactly these values (verifyCatalog).
type MarketSpec struct {
	ID           int
	Symbol       string // BASE-QUOTE
	BaseAssetID  int
	QuoteAssetID int
	BinanceSym   string // lower-case Binance stream symbol; "" = no live feed

	BandLo      oms.Money // the engine's minPrice
	BandHi      oms.Money // the engine's maxPrice
	Tick        oms.Money
	Lot         oms.Money // also the engine's minQuantity
	MaxQuantity oms.Money

	// AnchorStart is the reference price until the first live price arrives,
	// and the start of the fallback walk when none does.
	AnchorStart oms.Money
	// VolPerSec is the GBM fallback's per-second log-return stddev.
	VolPerSec float64

	// Order sizing for agents (base-asset units).
	MinQty float64
	MaxQty float64

	// Seeder targets per bot.
	BaseFloat oms.Money // base asset
}

// Every market refuses an order above this notional. The minimum notional is
// zero: above zero the core refuses every market sell.
var maxNotional = oms.MustMoney("9000000")

// Codes answers the base and quote asset codes of the symbol.
func (m MarketSpec) Codes() (base, quote string) {
	base, quote, _ = strings.Cut(m.Symbol, "-")
	return base, quote
}

// Quantity is q as an order quantity this market accepts: whole lots, within
// the engine's bounds.
func (m MarketSpec) Quantity(q float64) oms.Money {
	return oms.QuantityFromFloat(q, m.Lot, m.MaxQuantity)
}

// DefaultMarkets is the sample table. An installed catalog binds its own
// market and asset IDs to these symbol-specific trading parameters.
func DefaultMarkets() []MarketSpec {
	btc := MarketSpec{
		ID: 1, Symbol: "BTC-USD", BaseAssetID: 1, BinanceSym: "btcusdt",
		BandLo: oms.MustMoney("1000"), BandHi: oms.MustMoney("1000000"), Tick: oms.MustMoney("0.01"),
		Lot: oms.MustMoney("0.00001"), MaxQuantity: oms.MustMoney("9000"),
		AnchorStart: oms.MustMoney("45000"), VolPerSec: 0.00009,
		MinQty: 0.001, MaxQty: 0.2, BaseFloat: oms.MustMoney("5"),
	}
	eth := MarketSpec{
		ID: 2, Symbol: "ETH-USD", BaseAssetID: 2, BinanceSym: "ethusdt",
		BandLo: oms.MustMoney("50"), BandHi: oms.MustMoney("50000"), Tick: oms.MustMoney("0.01"),
		Lot: oms.MustMoney("0.0001"), MaxQuantity: oms.MustMoney("9000"),
		AnchorStart: oms.MustMoney("1470"), VolPerSec: 0.000125,
		MinQty: 0.01, MaxQty: 5, BaseFloat: oms.MustMoney("100"),
	}
	sol := MarketSpec{
		ID: 3, Symbol: "SOL-USD", BaseAssetID: 3, BinanceSym: "solusdt",
		BandLo: oms.MustMoney("1"), BandHi: oms.MustMoney("5000"), Tick: oms.MustMoney("0.01"),
		Lot: oms.MustMoney("0.001"), MaxQuantity: oms.MustMoney("90000"),
		AnchorStart: oms.MustMoney("57"), VolPerSec: 0.00016,
		MinQty: 0.1, MaxQty: 100, BaseFloat: oms.MustMoney("2000"),
	}
	xrp := MarketSpec{
		ID: 4, Symbol: "XRP-USD", BaseAssetID: 4, BinanceSym: "xrpusdt",
		BandLo: oms.MustMoney("0.01"), BandHi: oms.MustMoney("100"), Tick: oms.MustMoney("0.0001"),
		Lot: oms.MustMoney("0.1"), MaxQuantity: oms.MustMoney("9000000"),
		AnchorStart: oms.MustMoney("0.74"), VolPerSec: 0.000145,
		MinQty: 10, MaxQty: 5000, BaseFloat: oms.MustMoney("100000"),
	}
	doge := MarketSpec{
		ID: 5, Symbol: "DOGE-USD", BaseAssetID: 5, BinanceSym: "dogeusdt",
		BandLo: oms.MustMoney("0.001"), BandHi: oms.MustMoney("10"), Tick: oms.MustMoney("0.00001"),
		Lot: oms.MustMoney("1"), MaxQuantity: oms.MustMoney("9000000"),
		AnchorStart: oms.MustMoney("0.047"), VolPerSec: 0.00017,
		MinQty: 100, MaxQty: 50000, BaseFloat: oms.MustMoney("1000000"),
	}
	// The USDT pairs trade like their USD twins; only the quote differs.
	btcUSDT, ethUSDT := btc, eth
	btcUSDT.ID, btcUSDT.Symbol, btcUSDT.QuoteAssetID = 6, "BTC-USDT", 6
	ethUSDT.ID, ethUSDT.Symbol, ethUSDT.QuoteAssetID = 7, "ETH-USDT", 6
	return []MarketSpec{btc, eth, sol, xrp, doge, btcUSDT, ethUSDT}
}

// Config is the full sim configuration (populated from flags in main.go).
type Config struct {
	GatewayURL       string // oe-gateway REST base (scheme://host:port; the client adds /api/v2)
	StreamURL        string // oe-stream user stream, e.g. ws://127.0.0.1:8081/ws/v2 ("" = no followers)
	MarketWSURL      string
	Markets          []MarketSpec
	InstalledCatalog bool
	BotBase          int64 // first bot userId; population is contiguous from here
	BotsPerMarket    int   // makers+takers+noise share this pool per market
	CanaryBot        int64

	// Stabilizer is the per-market liquidity backstop (one bot per market at
	// StabilizerBase+i). Privileged-funded (StabilizerFundMult x the normal
	// float) so it can always quote the missing side.
	StabilizerEnabled  bool
	StabilizerBase     int64
	StabilizerFundMult int64

	// USDFloat is the quote funding target per bot, in its own market's quote
	// (USD or USDT); the base side is the per-market BaseFloat.
	USDFloat oms.Money

	// Gateway client settings (flags in main.go).
	Retry            oms.RetryPolicy
	HTTPTimeout      time.Duration
	KeyedCancels     bool
	KeyedWindow      time.Duration // 0 = the gateway's idempotencyWindowMs
	KeyedStatsFile   string
	KeyedStatsEvery  time.Duration
	KeyedWindowsKept int
	FaucetMax        map[int]oms.Money // per-request deposit cap per asset
	SeedWorkers      int               // bot users funded at once
	FaucetInterval   time.Duration     // least time between two deposits of one user

	// BandMarginPct keeps the reference price this % inside each edge of the
	// engine band (lo*1.15 and hi*0.85 at 15), so quotes around it stay legal.
	BandMarginPct float64
}

func DefaultConfig() Config {
	return Config{
		GatewayURL:    "http://127.0.0.1:8080",
		MarketWSURL:   "ws://127.0.0.1:8081/ws",
		Markets:       DefaultMarkets(),
		BotBase:       900001,
		BotsPerMarket: 10,
		CanaryBot:     900999,

		StabilizerEnabled:  false,  // DISABLED 2026-07-15: pro-cyclical clearStale crashed BTC to the band floor in a downmove; needs redesign before re-enabling
		StabilizerBase:     900900, // one per market: 900900..; clear of the 900001-900070 pool and the 900999 canary
		StabilizerFundMult: 50,

		USDFloat:      oms.MustMoney("1000000"),
		BandMarginPct: 15,
	}
}

// SelectMarkets accepts the sample symbol list ("" = all) or the explicit
// market and asset bindings of an installed catalog.
func (c *Config) SelectMarkets(symbols string) error {
	if rows, ok := strings.CutPrefix(symbols, "catalog:"); ok {
		return c.installCatalog(rows)
	}
	if strings.Contains(symbols, ":") {
		return errors.New("expected symbols or catalog:marketId:SYMBOL:baseId:quoteId,...")
	}
	if symbols == "" {
		return nil
	}
	want := map[string]bool{}
	for _, s := range strings.Split(symbols, ",") {
		want[strings.TrimSpace(strings.ToUpper(s))] = true
	}
	var sel []MarketSpec
	for _, m := range c.Markets {
		if want[m.Symbol] {
			sel = append(sel, m)
		}
	}
	c.Markets = sel
	if len(sel) == 0 {
		return errors.New("no markets selected")
	}
	return nil
}

// Bots returns the bot userIds assigned to market index i (0-based).
func (c *Config) Bots(i int) []int64 {
	out := make([]int64, c.BotsPerMarket)
	for j := range out {
		out[j] = c.BotBase + int64(i*c.BotsPerMarket+j)
	}
	return out
}

// StabilizerBot returns the backstop bot userId for market index i (0-based).
func (c *Config) StabilizerBot(i int) int64 { return c.StabilizerBase + int64(i) }

// AllBots returns every trading bot (excluding the canary).
func (c *Config) AllBots() []int64 {
	var out []int64
	for i := range c.Markets {
		out = append(out, c.Bots(i)...)
	}
	return out
}

// CanaryMarket hosts the canary's orders: the last, least visible market. The
// canary is funded in this market's quote.
func (c *Config) CanaryMarket() MarketSpec { return c.Markets[len(c.Markets)-1] }

// checkUsers refuses a configuration that gives one user two roles.
func (c *Config) checkUsers() error {
	seen := map[int64]bool{}
	for _, u := range c.Users() {
		if seen[u] {
			return fmt.Errorf("user %d is assigned twice (bots, stabilizers and the canary must not overlap)", u)
		}
		seen[u] = true
	}
	return nil
}

// Users returns every bot user this configuration drives: the trading bots,
// the stabilizers when enabled, and the canary.
func (c *Config) Users() []int64 {
	out := c.AllBots()
	if c.StabilizerEnabled {
		for i := range c.Markets {
			out = append(out, c.StabilizerBot(i))
		}
	}
	return append(out, c.CanaryBot)
}
