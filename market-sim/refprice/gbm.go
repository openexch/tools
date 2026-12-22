package refprice

import (
	"math"
	"math/rand"
	"sync"
	"time"

	"github.com/openexch/tools/market-sim/dist"
)

// GBMSource is the self-contained fallback: geometric Brownian motion with
// occasional Hawkes-flavored jump bursts. It is first-class, not an
// afterthought — the demo must be indefinitely presentable without Binance
// egress.
type GBMSource struct {
	markets []GBMMarket
	step    time.Duration
	ticks   chan RefTick
	recent  []int // per walk: steps the last jump is still remembered

	mu      sync.Mutex
	started bool
	stop    chan struct{}
	wg      sync.WaitGroup
}

// GBMMarket is one walk. Every market whose MarketBand names it follows it.
type GBMMarket struct {
	Symbol    string  // the walk's name
	VolPerSec float64 // stddev of log-return per second, jumps included
}

func NewGBMSource(markets []GBMMarket, step time.Duration) *GBMSource {
	if step <= 0 {
		step = 250 * time.Millisecond
	}
	return &GBMSource{
		markets: markets,
		step:    step,
		recent:  make([]int, len(markets)),
		ticks:   make(chan RefTick, 256),
	}
}

func (g *GBMSource) Name() string          { return "gbm" }
func (g *GBMSource) Ticks() <-chan RefTick { return g.ticks }
func (g *GBMSource) Healthy() bool         { return true }

func (g *GBMSource) Start() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.started {
		return
	}
	g.started = true
	g.stop = make(chan struct{})
	g.wg.Add(1)
	go g.run(g.stop)
}

func (g *GBMSource) Stop() {
	g.mu.Lock()
	if !g.started {
		g.mu.Unlock()
		return
	}
	g.started = false
	stop := g.stop
	g.mu.Unlock()
	close(stop)
	g.wg.Wait()
}

func (g *GBMSource) run(stop chan struct{}) {
	defer g.wg.Done()
	ticker := time.NewTicker(g.step)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-ticker.C:
			for i, m := range g.markets {
				select {
				case g.ticks <- RefTick{Symbol: m.Symbol, LogReturn: g.next(i), At: now}:
				default:
				}
			}
		}
	}
}

const (
	jumpP      = 0.0015 // chance of a jump per step
	jumpExcite = 0.01   // added per step of memory left
	jumpMemory = 10     // steps a jump is remembered
	// Jumps are 2 to 8 step deviations and come in about 0.25% of the steps,
	// which adds 7% to the variance. The steps are scaled down by it, so VolPerSec
	// is the volatility of the walk as a whole.
	jumpScale = 0.967
)

// next is walk i's log-return over one step.
func (g *GBMSource) next(i int) float64 {
	sigma := jumpScale * g.markets[i].VolPerSec * math.Sqrt(g.step.Seconds())
	r := sigma * rand.NormFloat64()
	// Rare jumps, self-exciting: a jump raises the chance of follow-on jumps
	// for a while (clustered volatility).
	if rand.Float64() < dist.BurstProbability(jumpP, float64(g.recent[i]), jumpExcite) {
		r += (rand.Float64()*6 + 2) * sigma * sign(rand.Float64()-0.5)
		g.recent[i] = jumpMemory // not added up: the jumps would feed themselves without end
	}
	if g.recent[i] > 0 {
		g.recent[i]--
	}
	return r
}

func sign(f float64) float64 {
	if f < 0 {
		return -1
	}
	return 1
}
