# market-sim

Agent-based market simulator and synthetic health check for Open Exchange. It drives the real user path: the gateway REST API under `/api/v2` (`oe-gateway`), with maker, taker, noise and depth agents anchored to a reference price (the live Binance mid when reachable, a GBM random walk when not). It follows the bots' orders on the user stream (`oe-stream`, `/ws/v2`) and doubles as the demo canary: it keeps checking that orders flow, fills happen, market data moves, settlement runs and the browser-facing CORS surface works.

## Build and run

```bash
go build -o market-sim .
go test ./...
./market-sim -version     # market-sim source <commit>: the tools commit the binary was linked with (unknown here)

# Fund the bot population (shortfall deposits only, safe to repeat; needs the gateway's treasury lane)
./market-sim -mode=seed -gateway-url=http://127.0.0.1:8080 -api-keys-file=/path/sim-keys -faucet-max=0:10000,1:5

# One-shot check: create a far-from-touch order, expect NEW, cancel, expect CANCELLED
./market-sim -mode=once -gateway-url=http://127.0.0.1:8080 -api-keys-file=/path/sim-keys

# Continuous simulation plus the health server
./market-sim -mode=run -gateway-url=http://127.0.0.1:8080 -stream-url=ws://127.0.0.1:8081/ws/v2 \
  -cors-origin=https://trade.example.com -api-keys-file=/path/sim-keys -faucet-max=0:10000,1:5 \
  -keyed-stats-file=/path/keyed.json
```

The release binary is the linux/arm64 cross-build of `runtime-e2e/arm64_sibling.py go-build`: pure Go, built twice from `git archive <commit>` and refused unless the two builds are byte-equal, with the commit linked in as `main.sourceSha`. A setting the simulator cannot run with (no `-stream-url` or `-cors-origin` in run mode, a bad `-faucet-max`, missing API keys, no markets) is refused before anything is sent, with exit 78 and the key's name.

Gateway side: `GATEWAY_AUTH_MODES` and `STREAM_AUTH_MODES` include `api-key`, with the same keys in `GATEWAY_API_KEYS_FILE`. Seeding requires a gateway configured to accept deposits for the simulator bots.

## Installed market catalogs

A build that binds an installed catalog lists `market-sim-catalog` in `market-sim -describe` (see below). Its version is raised whenever the market table changes; version 2 is the table below. Use `-markets=catalog:marketId:SYMBOL:baseAssetId:quoteAssetId,...` with the complete installed catalog, and `-faucet-max` with one entry per distinct asset. Market IDs and asset IDs are independent. Markets may share a base or a quote asset.

```text
-markets=catalog:1:BTC-USD:1:0,2:ETH-USD:2:0,3:SOL-USD:3:0,4:XRP-USD:4:0,5:DOGE-USD:5:0,6:BTC-USDT:1:6,7:ETH-USDT:2:6
-faucet-max=0:1000000,1:5,2:100,3:2000,4:100000,5:1000000,6:1000000
```

The installed profile supports any subset of these markets (`DefaultMarkets` in `config.go`):

| Symbol | Tick | Lot and minimum quantity | Minimum price | Maximum price | Maximum quantity |
|---|---|---|---|---|---|
| BTC-USD, BTC-USDT | 0.01 | 0.00001 | 1000 | 1000000 | 9000 |
| ETH-USD, ETH-USDT | 0.01 | 0.0001 | 50 | 50000 | 9000 |
| SOL-USD | 0.01 | 0.001 | 1 | 5000 | 90000 |
| XRP-USD | 0.0001 | 0.1 | 0.01 | 100 | 9000000 |
| DOGE-USD | 0.00001 | 1 | 0.001 | 10 | 9000000 |

Every asset has scale 8; every market has minimum notional 0 and maximum notional 9000000. Each funding pass compares all of these fields with the market and asset tables returned by `GET /api/v2/markets` before sending a deposit. A mismatch stops that pass. Only the simulator's own markets and their assets are compared: the gateway may list more, for example a market added while the exchange runs, and the simulator does not trade those. The initial check applies to seed, once and run modes. The gateway does not report the core's price collar, slippage, order rate, open order and position limits, so those are not compared.

Use the default bot IDs and API keys. Set the per-deposit caps to the normal bot targets for the selected assets (USD and USDT 1000000, BTC 5, DOGE 1000000, ETH 100, SOL 2000, XRP 100000). Each bot is funded in its own market's base and quote. Each market has eight regular bots and two depth bots. Depth bots receive triple the targets in paced deposits. One shared canary trades the market with the highest ID and receives only that market's quote. In run mode, every three minutes the simulator checks for balances below 90% of target and tops them up.

## Auth and idempotency

- **One API key per bot user**, the canary included. Keys come from `-api-keys-file`, in the gateway's `GATEWAY_API_KEYS_FILE` format: one `key:userId` per line, `#` for comments. A user listed twice, or a bot user without a key, is refused at start.
- **Headers only.** Keys are sent as `X-API-Key`, never in a URL.
- **Dev auth.** `-dev-auth` sends `Authorization: Bearer dev:<userId>` instead. Only a gateway with `dev` in its auth modes and `GATEWAY_ALLOW_DEV_AUTH=1` accepts it.
- **One key per logical request.** Every create, amend and deposit (and every single cancel with `-keyed-cancels`) gets a fresh UUID `Idempotency-Key`.
- **Retries reuse that key.** A resend after a transport error, a 504, or a 503/429 `CORE_UNAVAILABLE`, `OVERLOADED` or `RATE_LIMITED` with `keyFinal:false` reuses the key. A keyed resend never starts later than `-retry-max-elapsed` after the first send (default: half of the gateway's `idempotencyWindowMs`); with no window known, a keyed request is never resent.
- **Seeding runs users in parallel.** The gateway's faucet bucket (`GATEWAY_FAUCET_RATE`, 1/s) is per user, so `-seed-workers` users are funded at once. One user's deposits stay sequential, spaced by `-faucet-interval`; a faucet 429 is resent with the same key after its `Retry-After`.
- **Unknown deposits are not funded twice.** A deposit whose outcome stayed unknown is remembered; the next seeding pass resends it with its own key before it reads the balance, and drops it once it is decided or past the window.

## Keyed request counters

The sim counts keyed requests per user, the count a per-user request cap over one window refuses on (retries are counted separately):

- the most a user sent inside any one window (sliding),
- per-window p50, p99 and max (tumbling),
- stored versus not-stored outcomes.

The window is `-keyed-window`; 0 means the gateway's `idempotencyWindowMs`. Every `-keyed-stats-interval` the counters are logged as a `[keyed]` line and written to `-keyed-stats-file` as JSON.

## Configuration

Flags win over environment variables. `./market-sim -h` lists every flag with its default.

`./market-sim -describe` prints one JSON object: the interfaces the build serves (`provides`, here `market-sim-catalog`)
and speaks (`requires`, here `gateway-api` as an inclusive `[min, max]` range) and every environment key it reads
(`settings`). The package manifest is written from it.

| Flag | Env | Default |
|---|---|---|
| `-gateway-url` | `GATEWAY_URL` | `http://127.0.0.1:8080` (requests go to `<url>/api/v2/...`) |
| `-stream-url` | `SIM_STREAM_URL` | none; required in run mode unless `-user-stream=false` |
| `-api-keys-file` | `SIM_API_KEYS_FILE` | none |
| `-dev-auth` | `SIM_DEV_AUTH=1` | off |
| `-faucet-max` | `SIM_FAUCET_MAX` | none; per-request deposit cap as `assetId:amount,...` (the gateway's `GATEWAY_FAUCET_MAX_AMOUNT`) |
| `-seed-workers` | `SIM_SEED_WORKERS` | `16`; bot users funded at once while seeding |
| `-faucet-interval` | `SIM_FAUCET_INTERVAL` | `1s`; least time between two deposits of one user, the period of the gateway's `GATEWAY_FAUCET_RATE` |
| `-keyed-stats-file` | `SIM_KEYED_STATS_FILE` | none (stats line only) |
| `-keyed-window`, `-keyed-stats-interval`, `-keyed-windows-kept` | | `0`, `30s`, `64` |
| `-keyed-cancels` | | off |
| `-retry-attempts`, `-retry-backoff`, `-retry-max-backoff`, `-retry-max-elapsed` | | `4`, `200ms`, `2s`, `0` |
| `-http-timeout` | | `10s` per attempt |
| `-boot-wait` | | `2m` for `/api/v2/status` to read ready |
| `-market-ws-url` | `MARKET_WS_URL` | `ws://127.0.0.1:8081/ws` (the market-data service; feeds `market_data_fresh` and `book_depth`) |
| `-source` | `SIM_SOURCE` | `auto` (`auto`, `binance`, `gbm`) |
| `-binance-url` | `SIM_BINANCE_URL` | `wss://stream.binance.com:9443/ws` |
| `-health-addr` | `SIM_HEALTH_ADDR` | `127.0.0.1:8090` (empty disables) |
| `-cors-origin` | `SIM_CORS_ORIGIN` | none; required in run mode: the browser origin the CORS canary asserts |
| `-public-url` | `SIM_PUBLIC_URL` | public gateway edge probed by the CORS canary (empty: only the local gateway is probed, there is no `cors_public` check) |
| `-edge-ws-url` | `SIM_EDGE_WS_URL` | public market-data WebSocket to watch, the path a visitor uses; required: empty registers `edge_feed_fresh` as a failing critical check with the text `SIM_EDGE_WS_URL not configured`, so the simulator reads unhealthy |
| `-anchor-file` | `SIM_ANCHOR_FILE` | `anchors.json` (reference-price persistence, empty disables) |
| `-markets` | | all markets in `DefaultMarkets`, or select symbols or an installed catalog |
| `-bot-base`, `-bots-per-market`, `-canary-bot` | | `900001`, `10`, `900999` |
| `-global-ops` | | `100` gateway operations per second across all markets, shared evenly (see below) |

## Health surface

- `GET /health`: 200 or 503 plus per-check JSON. Every check below is critical: it gates the overall verdict, and a critical check not refreshed within 2 minutes fails closed. A key that is left empty never turns a check off; the check is registered failing with the key's name in its text.
- `GET /metrics`: Prometheus text (`sim_healthy`, `sim_check{name,critical}`, `sim_orders_placed_total`, `sim_fills_total`, `sim_errors_total` and more).
- `POST /control`: `{"pause":true|false}` suspends or resumes agents; `{"source":"auto"|"binance"|"gbm"}` switches the reference source.

Critical checks and the setting each needs on the box:

| Check | Passes when | Setting it needs |
|---|---|---|
| `gateway_ready` | `/api/v2/status` reads ready | `-gateway-url` |
| `market_data_fresh` | every market delivered a frame on the local market feed within 30 s; fails with `market feed silent over 30s: <symbol>(last frame <age>)` | `-market-ws-url` at the market-data service |
| `book_depth` | every market shows at least 18 levels a side from a live feed (2 minutes of warm-up after start); fails with `book below 18 levels a side: <symbol>(<bids>/<asks>)`, or `(feed silent, ...)` or `(book marked stale)` | `-market-ws-url` |
| `edge_feed_fresh` | the first market delivered a frame on the public viewer path within 60 s (90 s of warm-up); fails with `edge feed silent over 60s: <symbol> last frame <age>` | `-edge-ws-url` at the public market host (Cloudflare, the reverse proxy, the service); in a fixture, the service's public bind |
| `fills_recent` | a fill within 5 minutes | the takers running: `-api-keys-file` (or `-dev-auth`) and `-stream-url` |
| `bot_funding` | the last funding pass succeeded and ended within 9 minutes; fails with `re-seed failed <age>: <reason>` until a later pass succeeds | the same settings as seeding: `-faucet-max`, `-api-keys-file` |
| `canary_order_roundtrip` | create, NEW, cancel, CANCELLED on the canary bot | the canary bot's key in `-api-keys-file`, `-canary-bot` |
| `cors_local` | a browser-style preflight and GET carry `Access-Control-Allow-Origin` for `-cors-origin` on the local gateway | `-cors-origin` |
| `cors_public` | the same against the public edge | `-public-url` (without it the check does not exist) and `-cors-origin` |

The market feed speaks the viewer protocol: one connection per market, one `subscribe` each. A frame it cannot decode (a price that is a JSON number, a missing `journalSeq`, an unknown `updateType`) is not counted as a sign of life: the connection restarts and the check text carries `simulator cannot decode <FRAME>: <field> ...`. A book sent with `"stale":true` is not a sign of life either.

## Design points

- The reference price is the live mid. At start the simulator waits up to 15 s for the first live price of every market and takes it at once, before any order is sent; it replaces the price restored from `-anchor-file`. From then on a move is capped at 0.5% per update and 3% per minute, so after an outage the price returns to the live level step by step.
- While the live source is down the GBM fallback continues from the last price. Its volatility is that of the real coin (50 to 95 percent a year). Artificial pumps and dumps run only then and move the price by 0.1 to 0.5 percent each.
- Markets on the same base asset (BTC-USD and BTC-USDT) share one fallback walk, pumps and dumps included.
- `-global-ops` is dealt out evenly to the BUY and the SELL quotes of every market; what one does not use, the others may borrow. Quotes come before takers and noise when the budget is short.
- The reference price stays 15% inside each edge of the engine band (minimum price x 1.15, maximum price x 0.85). When the live price is outside, that market sends no new orders and logs it until the price is back; the canary fails if it is the canary's market.
- Agents space their prices by a quote step of about 1.5 basis points of the reference price: a whole number of ticks, at least one. Quantities are rounded down to whole lots, at least one lot.
- Agents place and cancel. They never amend; a reprice is cancel then re-place.
- Money is an 8-decimal fixed-point string end to end (`oms.Money`); order ids stay strings.
- Rejects arrive as 4xx/503 error bodies; an error carrying a core `reason` is turned back into a reject. The engine's own decision arrives later on the stream.
- The sim sends no `clientOrderId`. The maker's orphan sweep cancels any order on its market it does not track, which is safe only because each bot user belongs to the sim alone.
- The user stream delivers only live `order` frames to the agents. The rows of an orders snapshot (sent on subscribe and after a `resync`) move only the resume position; after a resync an agent learns its open orders from its periodic reconcile read (`GET /api/v2/orders`).
- At start the sim refuses to run if a configured market id, symbol or tick differs from `GET /api/v2/markets`. Band, tick and lot per market live in `DefaultMarkets` in `config.go`.
- Bot population: user ids from 900001 (10 per market by default, 900001 to 900070 for the seven markets) and the canary bot 900999, disjoint from dev and test user ranges. The stabilizer agent (900900 and up) is disabled by default in `config.go`. Overlapping ids are refused at start.

## Packages

| Package | Purpose |
|---|---|
| `oms` | Typed client for the gateway v2 REST API and user stream, API keys, idempotency keys and keyed counters, the fixed-point `Money` type |
| `agents` | Maker, taker, noise, depth and stabilizer agents, rate limiting, scheduling |
| `dist` | Order-flow distributions |
| `refprice` | Reference-price sources: Binance WebSocket, GBM fallback, failover router |
| `feed` | Market-data WebSocket reader and local book |
| `health` | Health registry, canary, CORS probe, HTTP server |
| `accounts` | Idempotent bot funding |
