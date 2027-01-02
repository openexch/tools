package main

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/openexch/tools/market-sim/oms"
)

// Everything the simulator trades with on an installed catalog comes from the
// installation: the markets and their asset IDs from -markets, the funding
// from -faucet-max, the trading rules from the gateway. It has no table of
// markets, so it trades whatever market it is given.

// dollars are the quote assets worth one dollar. Binance has its prices in
// USDT, and a pair of two of them stands still.
var dollars = map[string]bool{"USD": true, "USDT": true, "USDC": true}

const (
	usualVol = 0.00015 // VolPerSec of a market, about that of the large coins
	// steadyVol is VolPerSec of a pair of two dollars.
	steadyVol = 0.000001

	// A bot's orders are this share of its base float: at most one in 25, the
	// usual smallest one in 12,500.
	largestShare  = 25
	smallestShare = 12500
)

// binanceSymbol is the Binance stream of a pair, "" for one that has none. A
// pair Binance does not list delivers nothing.
func binanceSymbol(base, quote string) string {
	if dollars[quote] {
		quote = "USDT"
	}
	if base == quote || base == "USD" {
		return ""
	}
	return strings.ToLower(base + quote)
}

// installCatalog reads the market and asset IDs of an installation. Neither
// can be inferred from the sample table or the order of the rows.
func (c *Config) installCatalog(rows string) error {
	symbols := map[string]bool{}
	used := map[int]bool{}
	// Markets may share an asset, so an asset code and its ID must agree in
	// both directions over all rows.
	ids := map[string]int{}
	codes := map[int]string{}
	bind := func(code, field string) (int, error) {
		id, err := strconv.Atoi(field)
		if err != nil || strconv.Itoa(id) != field || id < 0 || id >= 64 {
			return 0, fmt.Errorf("invalid %s asset ID %q", code, field)
		}
		if other, ok := codes[id]; ok && other != code {
			return 0, fmt.Errorf("asset ID %d is given to both %s and %s", id, other, code)
		}
		if other, ok := ids[code]; ok && other != id {
			return 0, fmt.Errorf("%s has two asset IDs, %d and %d", code, other, id)
		}
		ids[code], codes[id] = id, code
		return id, nil
	}
	var markets []MarketSpec
	for _, row := range strings.Split(rows, ",") {
		f := strings.Split(row, ":")
		if len(f) != 4 {
			return errors.New("catalog entries must be marketId:SYMBOL:baseId:quoteId")
		}
		m := MarketSpec{Symbol: f[1], VolPerSec: usualVol}
		base, quote := m.Codes()
		if base == "" || quote == "" || base == quote || strings.Contains(quote, "-") || symbols[f[1]] {
			return fmt.Errorf("invalid or repeated market %q", f[1])
		}
		symbols[f[1]] = true
		if dollars[base] && dollars[quote] {
			m.VolPerSec = steadyVol
		}
		m.BinanceSym = binanceSymbol(base, quote)
		id, err := strconv.Atoi(f[0])
		if err != nil || strconv.Itoa(id) != f[0] || id < 1 || id > 64 || used[id] {
			return fmt.Errorf("invalid or repeated market ID %q", f[0])
		}
		used[id] = true
		m.ID = id
		if m.BaseAssetID, err = bind(base, f[2]); err != nil {
			return err
		}
		if m.QuoteAssetID, err = bind(quote, f[3]); err != nil {
			return err
		}
		markets = append(markets, m)
	}
	// Keep the bot pools stable on a reordered input.
	sort.Slice(markets, func(i, j int) bool { return markets[i].ID < markets[j].ID })
	c.Markets, c.InstalledCatalog = markets, true
	return nil
}

// fundFromCaps takes each asset's per-deposit limit as the funding target of a
// normal bot, so a target is one request. The larger depth targets are still
// chunked and paced by the seeder. The sizes of the orders follow from it.
func (c *Config) fundFromCaps() error {
	traded := map[int]bool{}
	for i := range c.Markets {
		m := &c.Markets[i]
		traded[m.BaseAssetID], traded[m.QuoteAssetID] = true, true
		m.BaseFloat, m.QuoteFloat = c.FaucetMax[m.BaseAssetID], c.FaucetMax[m.QuoteAssetID]
		if m.BaseFloat <= 0 || m.QuoteFloat <= 0 {
			return fmt.Errorf("%s needs a simulator limit for each of its assets, %d and %d", m.Symbol, m.BaseAssetID, m.QuoteAssetID)
		}
		m.MaxQty = m.BaseFloat.Float() / largestShare
		m.MinQty = m.BaseFloat.Float() / smallestShare
	}
	if len(c.FaucetMax) != len(traded) {
		return fmt.Errorf("expected one simulator limit for each of the %d traded assets, got %d", len(traded), len(c.FaucetMax))
	}
	return nil
}

// bindRules checks the simulator's own markets in the gateway snapshot and
// takes their trading rules from it. A rule that differs from the one of an
// earlier pass is refused: the agents trade by the first. The gateway may list
// more markets and assets, a market can be added while the exchange runs; they
// are not traded and not checked. An ID, code or symbol listed twice is
// refused in any row.
func (c *Config) bindRules(got oms.MarketCatalog) error {
	own := map[int]bool{}
	for _, m := range c.Markets {
		own[m.BaseAssetID], own[m.QuoteAssetID] = true, true
	}
	assets := map[oms.ID]string{}
	codes := map[string]bool{}
	for _, a := range got.Assets {
		if a.AssetID == nil || a.Code == "" || assets[*a.AssetID] != "" || codes[a.Code] {
			return errors.New("gateway reports an invalid or repeated asset")
		}
		if own[int(*a.AssetID)] && a.Scale != 8 {
			return fmt.Errorf("asset %s has unsupported scale %d", a.Code, a.Scale)
		}
		codes[a.Code] = true
		assets[*a.AssetID] = a.Code
	}
	markets := map[oms.ID]oms.MarketInfo{}
	symbols := map[string]bool{}
	for _, row := range got.Markets {
		if _, dup := markets[row.MarketID]; dup {
			return fmt.Errorf("gateway repeats market ID %d", row.MarketID)
		}
		if symbols[row.Symbol] {
			return fmt.Errorf("gateway repeats market symbol %s", row.Symbol)
		}
		symbols[row.Symbol] = true
		markets[row.MarketID] = row
	}
	bound := make([]MarketSpec, len(c.Markets))
	for i, m := range c.Markets {
		r, ok := markets[oms.ID(m.ID)]
		base, quote := m.Codes()
		switch {
		case !ok || r.Symbol != m.Symbol:
			return fmt.Errorf("gateway market %d does not match %s", m.ID, m.Symbol)
		case r.BaseAssetID == nil || *r.BaseAssetID != oms.ID(m.BaseAssetID) || r.BaseAsset != base || assets[*r.BaseAssetID] != base,
			r.QuoteAssetID == nil || *r.QuoteAssetID != oms.ID(m.QuoteAssetID) || r.QuoteAsset != quote || assets[*r.QuoteAssetID] != quote:
			return fmt.Errorf("%s asset bindings differ from the installed catalog", m.Symbol)
		case r.TickSize <= 0 || r.LotSize <= 0 || r.MinPrice <= 0 || r.MaxPrice <= r.MinPrice,
			r.MinQuantity <= 0 || r.MaxQuantity < r.MinQuantity || r.MinNotional == nil || r.MaxNotional <= 0 || *r.MinNotional > r.MaxNotional:
			return fmt.Errorf("%s has incomplete trading rules at the gateway", m.Symbol)
		}
		n := m
		n.Tick, n.Lot, n.BandLo, n.BandHi = r.TickSize, r.LotSize, r.MinPrice, r.MaxPrice
		n.MinQuantity, n.MaxQuantity, n.MinNotional, n.MaxNotional = r.MinQuantity, r.MaxQuantity, *r.MinNotional, r.MaxNotional
		// Without a live price the market starts in the middle of its range, on
		// the scale of its edges: a range of 1 to 10,000 starts at 100.
		n.AnchorStart = oms.MoneyFromFloat(math.Sqrt(r.MinPrice.Float()*r.MaxPrice.Float())).RoundToTick(n.Tick).Clamp(n.BandLo, n.BandHi)
		if m.VolPerSec == steadyVol && r.MinPrice < oms.MustMoney("1") && r.MaxPrice > oms.MustMoney("1") {
			n.AnchorStart = oms.MustMoney("1")
		}
		if m.Tick != 0 && n != m {
			return fmt.Errorf("the trading rules of %s changed while the simulator runs: restart it", m.Symbol)
		}
		bound[i] = n
	}
	copy(c.Markets, bound)
	return nil
}
