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

// Bind the simulator tuning by symbol only. Neither market IDs nor asset
// IDs can be inferred from the sample catalog or the order of the rows.
func (c *Config) installCatalog(rows string) error {
	templates := map[string]MarketSpec{}
	for _, m := range DefaultMarkets() {
		templates[m.Symbol] = m
	}
	used := map[int]bool{}
	assets := map[int]bool{}
	var markets []MarketSpec
	usd := -1
	for _, row := range strings.Split(rows, ",") {
		f := strings.Split(row, ":")
		if len(f) != 4 {
			return errors.New("catalog entries must be marketId:SYMBOL:baseId:quoteId")
		}
		m, ok := templates[f[1]]
		if !ok {
			return fmt.Errorf("unsupported or repeated simulator market %q", f[1])
		}
		delete(templates, f[1])
		id, err := strconv.Atoi(f[0])
		if err != nil || strconv.Itoa(id) != f[0] || id < 1 || id > 64 || used[id] {
			return fmt.Errorf("invalid or repeated market ID %q", f[0])
		}
		used[id] = true
		base, err := strconv.Atoi(f[2])
		if err != nil || strconv.Itoa(base) != f[2] || base < 0 || base >= 64 || assets[base] {
			return fmt.Errorf("invalid or repeated base ID %q", f[2])
		}
		assets[base] = true
		quote, err := strconv.Atoi(f[3])
		if err != nil || strconv.Itoa(quote) != f[3] || quote < 0 || quote >= 64 || assets[quote] || (usd != -1 && usd != quote) {
			return fmt.Errorf("invalid or inconsistent USD ID %q", f[3])
		}
		usd = quote
		m.ID, m.BaseAssetID = id, base
		markets = append(markets, m)
	}
	// Keep the bot pools stable on a reordered input.
	sort.Slice(markets, func(i, j int) bool { return markets[i].ID < markets[j].ID })
	c.Markets, c.USDAssetID, c.InstalledCatalog = markets, usd, true
	return nil
}

// The installed profile funds one normal bot float per request. The
// larger depth targets are still chunked and paced by the seeder.
func (c *Config) checkCatalogCaps() error {
	if len(c.FaucetMax) != len(c.Markets)+1 || c.FaucetMax[c.USDAssetID] != c.USDFloat {
		return errors.New("expected the simulator limits for the installed assets including USD")
	}
	for _, m := range c.Markets {
		if c.FaucetMax[m.BaseAssetID] != m.BaseFloat {
			return fmt.Errorf("wrong simulator limit for %s base asset", m.Symbol)
		}
	}
	return nil
}

// verifyCatalog checks the complete gateway snapshot. The first supported
// profile has one USD quote and a one-unit lot at eight decimal places.
// Custom sizing rules would also require changes to the agent strategies.
func (c *Config) verifyCatalog(got oms.MarketCatalog) error {
	if len(got.Markets) != len(c.Markets) || len(got.Assets) != len(c.Markets)+1 {
		return errors.New("gateway market or asset count differs from the installed catalog")
	}
	assets := map[oms.ID]string{}
	for _, a := range got.Assets {
		if a.AssetID == nil || a.Code == "" || a.Scale != 8 || assets[*a.AssetID] != "" {
			return errors.New("gateway reports an invalid or repeated asset")
		}
		assets[*a.AssetID] = a.Code
	}
	markets := map[oms.ID]oms.MarketInfo{}
	for _, row := range got.Markets {
		if _, dup := markets[row.MarketID]; dup {
			return fmt.Errorf("gateway repeats market ID %d", row.MarketID)
		}
		markets[row.MarketID] = row
	}
	for _, m := range c.Markets {
		r, ok := markets[oms.ID(m.ID)]
		base := strings.TrimSuffix(m.Symbol, "-USD")
		switch {
		case !ok || r.Symbol != m.Symbol:
			return fmt.Errorf("gateway market %d does not match %s", m.ID, m.Symbol)
		case r.BaseAssetID == nil || *r.BaseAssetID != oms.ID(m.BaseAssetID) || r.BaseAsset != base || assets[*r.BaseAssetID] != base,
			r.QuoteAssetID == nil || *r.QuoteAssetID != oms.ID(c.USDAssetID) || r.QuoteAsset != "USD" || assets[*r.QuoteAssetID] != "USD":
			return fmt.Errorf("%s asset bindings differ from the installed catalog", m.Symbol)
		case r.TickSize != m.Tick || r.LotSize != 1 || r.MinPrice != m.BandLo || r.MaxPrice != m.BandHi:
			return fmt.Errorf("%s has unsupported tick, lot or price bounds", m.Symbol)
		case r.MinQuantity != 1 || r.MaxQuantity != oms.MustMoney("1000000") ||
			r.MinNotional == nil || *r.MinNotional != 0 || r.MaxNotional != math.MaxInt64:
			return fmt.Errorf("%s has unsupported quantity or notional bounds", m.Symbol)
		}
	}
	return nil
}
