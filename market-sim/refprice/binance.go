package refprice

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"github.com/openexch/tools/market-sim/logline"
)

// BinanceSource follows real Binance public streams (@bookTicker for the
// mid, @trade for taker flow) of every market over one connection. Markets with
// the same Binance symbol share its streams, and a symbol Binance does not list
// delivers nothing.
// It reconnects on failure and drops rather than blocks on a slow consumer.
type BinanceSource struct {
	baseURL string // wss://stream.binance.com:9443/ws
	markets []BinanceMarket

	ticks   chan RefTick
	lastMsg atomic.Int64 // unix nanos of last useful message across markets

	mu      sync.Mutex
	started bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

type BinanceMarket struct {
	Symbol     string // sim symbol, e.g. "BTC-USD"
	BinanceSym string // e.g. "btcusdt"
}

// NOTE: encoding/json matches keys case-INsensitively, and Binance payloads
// carry colliding key pairs ("b" bid price vs "B" bid qty, "e" event type vs
// "E" event time, "m" buyer-is-maker vs "M" ignore-flag). Every colliding
// key must be declared explicitly so exact-match wins; with only "b" tagged,
// the later "B" value silently overwrites it (we shipped quantities as mids
// before this was caught).
type binanceTrade struct {
	EventType    string `json:"e"`
	EventTime    int64  `json:"E"`
	Symbol       string `json:"s"`
	TradeID      int64  `json:"t"`
	Price        string `json:"p"`
	Quantity     string `json:"q"`
	TradeTime    int64  `json:"T"`
	IsBuyerMaker bool   `json:"m"`
	Ignore       bool   `json:"M"`
}

type binanceBookTicker struct {
	Symbol   string `json:"s"`
	BidPrice string `json:"b"`
	BidQty   string `json:"B"`
	AskPrice string `json:"a"`
	AskQty   string `json:"A"`
}

func NewBinanceSource(baseURL string, markets []BinanceMarket) *BinanceSource {
	return &BinanceSource{
		baseURL: baseURL,
		markets: markets,
		ticks:   make(chan RefTick, 1024),
	}
}

func (b *BinanceSource) Name() string          { return "binance" }
func (b *BinanceSource) Ticks() <-chan RefTick { return b.ticks }

// Healthy is true when any stream delivered a message recently. (Per-market
// staleness is visible to the router through tick absence; source-level
// health gates the failover.)
func (b *BinanceSource) Healthy() bool {
	last := b.lastMsg.Load()
	return last > 0 && time.Since(time.Unix(0, last)) < 10*time.Second
}

func (b *BinanceSource) Start() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.started {
		return
	}
	b.started = true
	ctx, cancel := context.WithCancel(context.Background())
	b.cancel = cancel
	symbols := map[string][]string{} // binance sym -> sim symbols
	var order []string
	for _, m := range b.markets {
		if m.BinanceSym == "" {
			continue
		}
		if symbols[m.BinanceSym] == nil {
			order = append(order, m.BinanceSym)
		}
		symbols[m.BinanceSym] = append(symbols[m.BinanceSym], m.Symbol)
	}
	if len(order) == 0 {
		return
	}
	outage := newOutageLog(b.Name(), 1)
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		b.streamLoop(ctx, outage, symbols, order)
	}()
}

func (b *BinanceSource) Stop() {
	b.mu.Lock()
	cancel := b.cancel
	b.started = false
	b.cancel = nil
	b.mu.Unlock()
	if cancel != nil {
		cancel()
		b.wg.Wait()
	}
}

// subscribePause keeps the requests of a connection under Binance's limit of
// five messages a second.
const subscribePause = 250 * time.Millisecond

type binanceRequest struct {
	Method string   `json:"method"`
	Params []string `json:"params"`
	ID     int      `json:"id"`
}

func subscription(id int, symbols ...string) binanceRequest {
	r := binanceRequest{Method: "SUBSCRIBE", ID: id}
	for _, s := range symbols {
		r.Params = append(r.Params, s+"@bookTicker", s+"@trade")
	}
	return r
}

func (b *BinanceSource) streamLoop(ctx context.Context, outage *outageLog, symbols map[string][]string, order []string) {
	const stream = "market streams"
	for ctx.Err() == nil {
		conn, _, err := websocket.DefaultDialer.DialContext(ctx, b.baseURL, nil)
		pause := 5 * time.Second
		if err != nil {
			err = fmt.Errorf("dial error: %w", err)
		} else {
			pause = time.Second
			err = b.read(ctx, conn, symbols, order, func() { outage.delivered(stream) })
			conn.Close()
		}
		if ctx.Err() == nil {
			outage.failed(stream, err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
	}
}

// read subscribes to every symbol at once and hands on what conn delivers until
// it fails. If Binance refuses that request, each symbol is asked for by
// itself, so one it does not take costs only its own price.
func (b *BinanceSource) read(ctx context.Context, conn *websocket.Conn, symbols map[string][]string, order []string, delivered func()) error {
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	if err := conn.WriteJSON(subscription(1, order...)); err != nil {
		return fmt.Errorf("subscribe: %w", err)
	}
	var single sync.WaitGroup
	quit := make(chan struct{})
	defer single.Wait()
	defer close(quit)
	for first := true; ; {
		conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		_, msg, err := conn.ReadMessage()
		if err != nil {
			return fmt.Errorf("read error: %w", err)
		}
		var head struct {
			EventType string          `json:"e"`
			EventTime json.RawMessage `json:"E"` // keeps "E" out of "e"
			Symbol    string          `json:"s"`
			ID        int             `json:"id"`
			Error     json.RawMessage `json:"error"`
			Message   string          `json:"msg"` // an error without an object
		}
		if json.Unmarshal(msg, &head) != nil {
			continue
		}
		if head.Symbol == "" {
			if len(head.Error) == 0 {
				if head.Message == "" {
					continue
				}
				head.ID, head.Error = 1, msg
			}
			if head.ID != 1 {
				if i := head.ID - 2; i >= 0 && i < len(order) {
					logline.Warnf("[refprice/%s] no live price for %v: %s", b.Name(), symbols[order[i]], head.Error)
				}
				continue
			}
			logline.Warnf("[refprice/%s] the common subscription was refused, asking symbol by symbol: %s", b.Name(), head.Error)
			single.Add(1)
			go func() {
				defer single.Done()
				for i, sym := range order {
					select {
					case <-quit:
						return
					case <-time.After(subscribePause):
					}
					conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
					if conn.WriteJSON(subscription(i+2, sym)) != nil {
						return // the read fails too
					}
				}
			}()
			continue
		}
		if first {
			first = false
			delivered()
		}
		if sims := symbols[strings.ToLower(head.Symbol)]; head.EventType == "trade" {
			b.handleTrade(sims, msg)
		} else {
			b.handleBookTicker(sims, msg)
		}
	}
}

func (b *BinanceSource) handleBookTicker(sims []string, msg []byte) {
	var t binanceBookTicker
	if err := json.Unmarshal(msg, &t); err != nil {
		return
	}
	bid, err1 := strconv.ParseFloat(t.BidPrice, 64)
	ask, err2 := strconv.ParseFloat(t.AskPrice, 64)
	if err1 != nil || err2 != nil || bid <= 0 || ask <= 0 {
		return
	}
	mid := (bid + ask) / 2
	b.lastMsg.Store(time.Now().UnixNano())
	for _, sym := range sims {
		b.emit(RefTick{Symbol: sym, Mid: mid, At: time.Now()})
	}
}

func (b *BinanceSource) handleTrade(sims []string, msg []byte) {
	var t binanceTrade
	if err := json.Unmarshal(msg, &t); err != nil || t.EventType != "trade" {
		return
	}
	qty, err := strconv.ParseFloat(t.Quantity, 64)
	if err != nil {
		return
	}
	b.lastMsg.Store(time.Now().UnixNano())
	// m=true means the buyer was the maker, i.e. the taker SOLD.
	side := "BUY"
	if t.IsBuyerMaker {
		side = "SELL"
	}
	for _, sym := range sims {
		b.emit(RefTick{Symbol: sym, TakerSide: side, Qty: qty, At: time.Now()})
	}
}

func (b *BinanceSource) emit(t RefTick) {
	select {
	case b.ticks <- t:
	default: // slow consumer: drop, never block the read loop
	}
}
