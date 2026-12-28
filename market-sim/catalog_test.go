package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openexch/tools/market-sim/oms"
)

func TestInstalledCatalogSelection(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.SelectMarkets("catalog:5:XRP-USD:5:4,3:ETH-USD:2:4,2:DOGE-USD:1:4,4:SOL-USD:3:4,1:BTC-USD:0:4"); err != nil {
		t.Fatal(err)
	}
	cfg.FaucetMax, _ = parseFaucetMax("4:1000000,1:1000000,0:5,2:100,3:2000,5:100000")
	if err := cfg.checkCatalogCaps(); err != nil {
		t.Fatal(err)
	}
	for i, expected := range []string{"BTC-USD", "DOGE-USD", "ETH-USD", "SOL-USD", "XRP-USD"} {
		m := cfg.Markets[i]
		if m.ID != i+1 || m.BaseAssetID != []int{0, 1, 2, 3, 5}[i] || m.Symbol != expected || m.QuoteAssetID != 4 {
			t.Fatalf("market %d got %+v", i+1, m)
		}
	}
	cfg.FaucetMax[0] = oms.MustMoney("10000")
	if cfg.checkCatalogCaps() == nil {
		t.Fatal("accepted a USD limit on BTC")
	}
	delete(cfg.FaucetMax, 0)
	if cfg.checkCatalogCaps() == nil {
		t.Fatal("accepted missing BTC limit")
	}
	for _, bad := range []string{
		"catalog:", "catalog:1:BTC-USD:0", "catalog:0:BTC-USD:0:4", "catalog:65:BTC-USD:0:4",
		"catalog:1:BTC-USD:0:64", "catalog:1:BTC-USD:0:0", "catalog:1:EUR-USD:0:4",
		"catalog:1:BTC-USD:0:4,1:ETH-USD:1:4", "catalog:1:BTC-USD:0:4,2:BTC-USD:1:4",
		"catalog:1:BTC-USD:0:4,2:ETH-USD:0:4", "catalog:1:BTC-USD:0:4,2:ETH-USD:1:3",
		"catalog:1:BTC-USD:0:4,2:ETH-USD:4:4", "catalog:1:BTC-USD:0:4,6:BTC-USDT:1:5",
		"catalog:1:BTC-USD:0:4,6:BTC-USDT:0:4", "catalog:1:BTC-USD:0:4,6:ETH-USDT:1:0", "catalog:1:BTC-USD:00:4", "catalog:1:BTC-USD:0:4,ETH-USD",
	} {
		c := DefaultConfig()
		if err := c.SelectMarkets(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// A non-default market ID, a base ID of zero, and USD in another slot.
const btcCatalog = `{"configVersion":1,
"markets":[{"marketId":"7","symbol":"BTC-USD","baseAsset":"BTC","quoteAsset":"USD","baseAssetId":"0","quoteAssetId":"4",
"tickSize":"0.01","lotSize":"0.00001","minPrice":"1000","maxPrice":"1000000","minQuantity":"0.00001",
"maxQuantity":"9000","minNotional":"0","maxNotional":"9000000"}],
"assets":[{"assetId":"4","code":"USD","scale":8},{"assetId":"0","code":"BTC","scale":8}]}`

func installedBTC(t *testing.T) Config {
	t.Helper()
	cfg := DefaultConfig()
	if err := cfg.SelectMarkets("catalog:7:BTC-USD:0:4"); err != nil {
		t.Fatal(err)
	}
	cfg.FaucetInterval = -1
	cfg.FaucetMax, _ = parseFaucetMax("0:5,4:1000000")
	return cfg
}

func TestInstalledCatalogRejectsBeforeFundingOrOrders(t *testing.T) {
	cfg := installedBTC(t)
	for _, change := range [][2]string{
		{`"marketId":"7"`, `"marketId":"1"`}, {`"BTC-USD"`, `"ETH-USD"`},
		{`"baseAsset":"BTC"`, `"baseAsset":"ETH"`}, {`"quoteAsset":"USD"`, `"quoteAsset":"EUR"`},
		{`"baseAssetId":"0",`, ""}, {`"baseAssetId":"0"`, `"baseAssetId":null`},
		{`"quoteAssetId":"4"`, `"quoteAssetId":"0"`}, {`"assetId":"0"`, `"assetId":"4"`},
		{`"code":"BTC"`, `"code":"SOL"`}, {`"scale":8`, `"scale":7`},
		{`"tickSize":"0.01"`, `"tickSize":"1"`}, {`"lotSize":"0.00001"`, `"lotSize":"0.00000001"`},
		{`"minPrice":"1000"`, `"minPrice":"50000"`}, {`"maxPrice":"1000000"`, `"maxPrice":"150000"`},
		{`"minQuantity":"0.00001"`, `"minQuantity":"0.00000001"`}, {`"maxQuantity":"9000"`, `"maxQuantity":"1000000"`},
		{`"minNotional":"0",`, ""}, {`"minNotional":"0"`, `"minNotional":"1"`},
		{`"maxNotional":"9000000"`, `"maxNotional":"92233720368.54775807"`},
	} {
		t.Run(change[0], func(t *testing.T) {
			body := strings.Replace(btcCatalog, change[0], change[1], 1)
			if !json.Valid([]byte(body)) || body == btcCatalog {
				t.Fatal("bad fixture")
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/api/v2/markets" {
					t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
				}
				io.WriteString(w, body)
			}))
			defer srv.Close()
			client := oms.NewClient(srv.URL, oms.DevAuth{})
			ctx, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			if err := seed(ctx, &cfg, client); err == nil {
				t.Fatal("seed accepted a conflicting catalog")
			}
			if err := onceCheck(ctx, &cfg, client); err == nil {
				t.Fatal("canary accepted a conflicting catalog")
			}
		})
	}
}

// A market added while the exchange runs, with its own new asset. Its rules
// and scale are not the simulator's business.
const (
	addedMarket = `{"marketId":"8","symbol":"NEW-USD","baseAsset":"NEW","quoteAsset":"USD","baseAssetId":"9","quoteAssetId":"4",
"tickSize":"5","lotSize":"3","minPrice":"5","maxPrice":"50","minQuantity":"3","maxQuantity":"9","minNotional":"1","maxNotional":"7"}`
	addedAsset = `{"assetId":"9","code":"NEW","scale":2}`
)

func withAdded(market, asset string) string {
	s := strings.Replace(btcCatalog, `"markets":[`, `"markets":[`+market+`,`, 1)
	return strings.Replace(s, `"assets":[`, `"assets":[`+asset+`,`, 1)
}

func TestInstalledCatalogAcceptsMoreGatewayMarkets(t *testing.T) {
	cfg := installedBTC(t)
	verify := func(body string) error {
		var got oms.MarketCatalog
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatal(err)
		}
		return cfg.verifyCatalog(got)
	}
	grown := withAdded(addedMarket, addedAsset)
	if err := verify(grown); err != nil {
		t.Fatalf("an added market was refused: %v", err)
	}
	for name, body := range map[string]string{
		"own tick changed":        strings.Replace(grown, `"tickSize":"0.01"`, `"tickSize":"1"`, 1),
		"own scale changed":       strings.Replace(grown, `"code":"BTC","scale":8`, `"code":"BTC","scale":7`, 1),
		"own market replaced":     strings.Replace(btcCatalog, `"marketId":"7"`, `"marketId":"8"`, 1),
		"own symbol listed twice": withAdded(strings.Replace(addedMarket, "NEW-USD", "BTC-USD", 1), addedAsset),
		"own market ID twice":     withAdded(strings.Replace(addedMarket, `"marketId":"8"`, `"marketId":"7"`, 1), addedAsset),
		"own asset code twice":    withAdded(addedMarket, strings.Replace(addedAsset, `"NEW"`, `"BTC"`, 1)),
		"own asset ID twice":      withAdded(addedMarket, strings.Replace(addedAsset, `"9"`, `"0"`, 1)),
	} {
		if verify(body) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestInstalledCatalogFundingAndCanary(t *testing.T) {
	cfg := installedBTC(t)
	var keyFile strings.Builder
	for _, uid := range cfg.Users() {
		fmt.Fprintf(&keyFile, "test-api-key-user-%d:%d\n", uid, uid)
	}
	keys, err := oms.ParseAPIKeys(bufio.NewScanner(strings.NewReader(keyFile.String())), "test")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	paid := map[[2]int]oms.Money{}
	status := ""
	catalog := btcCatalog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == "GET" && r.URL.Path == "/api/v2/markets" {
			io.WriteString(w, catalog)
			return
		}
		user, err := strconv.Atoi(strings.TrimPrefix(r.Header.Get("X-API-Key"), "test-api-key-user-"))
		if err != nil {
			t.Error("missing user key")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v2/balances":
			fmt.Fprintf(w, `{"assets":[{"assetId":"0","asset":"BTC","total":"%s"},{"assetId":"4","asset":"USD","total":"%s"}]}`,
				paid[[2]int{user, 0}], paid[[2]int{user, 4}])
		case "POST /api/v2/balances/deposit":
			var req oms.DepositResponse
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
			}
			if req.Amount != cfg.FaucetMax[int(req.AssetID)] || req.Amount <= 0 {
				t.Errorf("wrong size: %+v", req)
			}
			paid[[2]int{user, int(req.AssetID)}] += req.Amount
			json.NewEncoder(w).Encode(req)
		case "POST /api/v2/orders":
			var req oms.OrderResponse
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || user != 900999 || req.MarketID != 7 {
				t.Errorf("wrong order for user %d: %+v, %v", user, req, err)
			}
			status = "NEW"
			io.WriteString(w, `{"orderId":"1"}`)
		case "GET /api/v2/orders/1":
			fmt.Fprintf(w, `{"orderId":"1","status":"%s"}`, status)
		case "DELETE /api/v2/orders/1":
			status = "CANCELLED"
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	client := oms.NewClient(srv.URL, keys)
	client.SetIdempotencyWindow(time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := onceCheck(ctx, &cfg, client); err != nil {
		t.Fatal(err)
	}
	if err := seed(ctx, &cfg, client); err != nil {
		t.Fatal(err)
	}
	// The gateway lists one more market: the drained bot is topped up by the
	// next pass, and a fresh start works the same way.
	mu.Lock()
	catalog = withAdded(addedMarket, addedAsset)
	paid[[2]int{900001, 0}] = 0
	mu.Unlock()
	if err := seed(ctx, &cfg, client); err != nil {
		t.Fatalf("re-seed with an added market: %v", err)
	}
	if err := onceCheck(ctx, &cfg, client); err != nil {
		t.Fatalf("start with an added market: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if status != "CANCELLED" || len(paid) != 21 || paid[[2]int{900999, 4}] != cfg.USDFloat {
		t.Fatalf("canary %q or incorrect funding: %v", status, paid)
	}
	for id := 900001; id <= 900010; id++ {
		mult := oms.Money(1)
		if id == 900008 || id == 900009 {
			mult = 3
		}
		if paid[[2]int{id, 0}] != oms.MustMoney("5")*mult || paid[[2]int{id, 4}] != cfg.USDFloat*mult {
			t.Errorf("bot %d got incorrect assets or amounts: %v", id, paid)
		}
	}
}
