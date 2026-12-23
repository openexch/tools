package refprice

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// BinanceSource follows real Binance public streams (@bookTicker for the
// mid, @trade for taker flow). Markets with the same Binance symbol share one
// pair of streams.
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
	for _, m := range b.markets {
		if m.BinanceSym != "" {
			symbols[m.BinanceSym] = append(symbols[m.BinanceSym], m.Symbol)
		}
	}
	outage := newOutageLog(b.Name(), 2*len(symbols))
	for bin, sims := range symbols {
		bin, sims := bin, sims
		b.wg.Add(2)
		go func() {
			defer b.wg.Done()
			b.streamLoop(ctx, outage, sims, bin+"@bookTicker", b.handleBookTicker)
		}()
		go func() {
			defer b.wg.Done()
			b.streamLoop(ctx, outage, sims, bin+"@trade", b.handleTrade)
		}()
	}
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

func (b *BinanceSource) streamLoop(ctx context.Context, outage *outageLog, sims []string, stream string, handle func([]string, []byte)) {
	url := b.baseURL + "/" + stream
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		conn, _, err := websocket.DefaultDialer.DialContext(ctx, url, nil)
		if err != nil {
			if ctx.Err() == nil {
				outage.failed(stream, fmt.Errorf("dial error: %w", err))
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			continue
		}
		for delivers := false; ; {
			select {
			case <-ctx.Done():
				conn.Close()
				return
			default:
			}
			conn.SetReadDeadline(time.Now().Add(30 * time.Second))
			_, msg, err := conn.ReadMessage()
			if err != nil {
				outage.failed(stream, fmt.Errorf("read error: %w", err))
				conn.Close()
				break
			}
			if !delivers {
				delivers = true
				outage.delivered(stream)
			}
			handle(sims, msg)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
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
