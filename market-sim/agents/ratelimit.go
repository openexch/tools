package agents

import (
	"sync"
	"time"
)

// bucket is a token bucket; the Governor holds the lock.
type bucket struct {
	tokens, cap float64
}

// add fills the bucket and returns what did not fit.
func (b *bucket) add(tokens float64) float64 {
	b.tokens += tokens
	over := b.tokens - b.cap
	if over <= 0 {
		return 0
	}
	b.tokens = b.cap
	return over
}

// Use says what an operation is for. Quotes are the resting orders that make
// the book, kept apart by side; flow is what trades against them or decorates
// them (takers and noise).
type Use int

const (
	QuoteBuy Use = iota
	QuoteSell
	Flow
)

// quoteUse is the Use of a resting quote on side.
func quoteUse(side string) Use {
	if side == "SELL" {
		return QuoteSell
	}
	return QuoteBuy
}

type lane struct {
	market int
	use    Use
}

// Governor shares one operations budget between the markets and combines it
// with per-bot limits sized safely under the gateway's per-user limits. It
// never blocks: agents SKIP an action when throttled (a signal, not an error).
//
// The budget is dealt out evenly to one lane per market and side, so no market
// and no side can use up another one's share. What a lane does not use goes to
// a common pool. A quote takes from its lane first and from the pool when the
// lane is empty. Takers and noise have no lane: they take from the pool, and
// only while it is at least half full, so they stand back first when the
// quotes need the budget.
type Governor struct {
	mu                sync.Mutex
	now               func() time.Time
	last              time.Time
	rate              float64 // operations per second, all lanes together
	lanes             map[lane]*bucket
	pool              bucket
	bots              map[int64]*botBucket
	botRate, botBurst float64
}

type botBucket struct {
	bucket
	last time.Time
}

// NewGovernor shares rate operations a second between markets. At most one
// second of the budget is saved up: half in the lanes (at least one operation
// each), half in the pool.
func NewGovernor(rate float64, markets []int, botRate, botBurst float64, now func() time.Time) *Governor {
	g := &Governor{
		now: now, last: now(), rate: rate,
		lanes: map[lane]*bucket{}, pool: bucket{tokens: rate / 2, cap: rate / 2},
		bots: map[int64]*botBucket{}, botRate: botRate, botBurst: botBurst,
	}
	each := rate / 2 / float64(2*len(markets))
	if each < 1 {
		each = 1
	}
	for _, m := range markets {
		g.lanes[lane{m, QuoteBuy}] = &bucket{tokens: each, cap: each}
		g.lanes[lane{m, QuoteSell}] = &bucket{tokens: each, cap: each}
	}
	return g
}

// Allow takes one gateway operation of bot on market for use. It is false,
// and takes nothing, when the bot or the budget has none left.
func (g *Governor) Allow(bot int64, market int, use Use) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.refill(now)

	b, ok := g.bots[bot]
	if !ok {
		b = &botBucket{bucket: bucket{tokens: g.botBurst, cap: g.botBurst}, last: now}
		g.bots[bot] = b
	}
	b.add(now.Sub(b.last).Seconds() * g.botRate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	from, least := &g.pool, 1.0
	if use == Flow {
		least = 1 + g.pool.cap/2
	} else if l := g.lanes[lane{market, use}]; l != nil && l.tokens >= 1 {
		from = l
	}
	if from.tokens < least {
		return false
	}
	from.tokens--
	b.tokens--
	return true
}

func (g *Governor) refill(now time.Time) {
	share := now.Sub(g.last).Seconds() * g.rate / float64(len(g.lanes))
	g.last = now
	for _, l := range g.lanes {
		g.pool.add(l.add(share))
	}
}
