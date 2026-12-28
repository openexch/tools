package main

import (
	"errors"
	"fmt"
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
		m.ID = id
		base, quote := m.Codes()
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

// assetFloats is the normal bot's funding target of every distinct asset the
// selected markets use.
func (c *Config) assetFloats() map[int]oms.Money {
	out := map[int]oms.Money{}
	for _, m := range c.Markets {
		out[m.BaseAssetID] = m.BaseFloat
		out[m.QuoteAssetID] = c.USDFloat
	}
	return out
}

// The installed profile funds one normal bot float per request. The
// larger depth targets are still chunked and paced by the seeder.
func (c *Config) checkCatalogCaps() error {
	want := c.assetFloats()
	if len(c.FaucetMax) != len(want) {
		return fmt.Errorf("expected one simulator limit for each of the %d installed assets, got %d", len(want), len(c.FaucetMax))
	}
	for id, limit := range want {
		if c.FaucetMax[id] != limit {
			return fmt.Errorf("the simulator limit of asset %d must be %s", id, limit)
		}
	}
	return nil
}

// verifyCatalog checks the simulator's own markets in the gateway snapshot:
// every field that GET /api/v2/markets reports for them must equal the
// simulator's table. The gateway may list more markets and assets, a market
// can be added while the exchange runs; they are not traded and not compared.
// An ID, code or symbol listed twice is refused in any row.
func (c *Config) verifyCatalog(got oms.MarketCatalog) error {
	own := c.assetFloats()
	assets := map[oms.ID]string{}
	codes := map[string]bool{}
	for _, a := range got.Assets {
		if a.AssetID == nil || a.Code == "" || assets[*a.AssetID] != "" || codes[a.Code] {
			return errors.New("gateway reports an invalid or repeated asset")
		}
		if _, traded := own[int(*a.AssetID)]; traded && a.Scale != 8 {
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
	for _, m := range c.Markets {
		r, ok := markets[oms.ID(m.ID)]
		base, quote := m.Codes()
		switch {
		case !ok || r.Symbol != m.Symbol:
			return fmt.Errorf("gateway market %d does not match %s", m.ID, m.Symbol)
		case r.BaseAssetID == nil || *r.BaseAssetID != oms.ID(m.BaseAssetID) || r.BaseAsset != base || assets[*r.BaseAssetID] != base,
			r.QuoteAssetID == nil || *r.QuoteAssetID != oms.ID(m.QuoteAssetID) || r.QuoteAsset != quote || assets[*r.QuoteAssetID] != quote:
			return fmt.Errorf("%s asset bindings differ from the installed catalog", m.Symbol)
		case r.TickSize != m.Tick || r.LotSize != m.Lot || r.MinPrice != m.BandLo || r.MaxPrice != m.BandHi:
			return fmt.Errorf("%s has unsupported tick, lot or price bounds", m.Symbol)
		case r.MinQuantity != m.Lot || r.MaxQuantity != m.MaxQuantity ||
			r.MinNotional == nil || *r.MinNotional != 0 || r.MaxNotional != maxNotional:
			return fmt.Errorf("%s has unsupported quantity or notional bounds", m.Symbol)
		}
	}
	return nil
}
