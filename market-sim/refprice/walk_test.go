package refprice

import (
	"math"
	"testing"
	"time"
)

// newWalkRouter is a router on the fallback source with its clock in the
// test's hand. elapse runs it for d, calling each after every step.
func newWalkRouter(vol float64, bands ...MarketBand) (r *Router, elapse func(d time.Duration, each func())) {
	now := time.Unix(1700000000, 0)
	var walks []GBMMarket
	seen := map[string]bool{}
	for _, b := range bands {
		if !seen[b.Walk] {
			seen[b.Walk] = true
			walks = append(walks, GBMMarket{Symbol: b.Walk, VolPerSec: vol})
		}
	}
	const step = 250 * time.Millisecond
	gbm := NewGBMSource(walks, step)
	r = NewRouter(nil, gbm, bands)
	r.now = func() time.Time { return now }
	return r, func(d time.Duration, each func()) {
		for ; d > 0; d -= step {
			now = now.Add(step)
			for i, w := range walks {
				r.consume("gbm", RefTick{Symbol: w.Symbol, LogReturn: gbm.next(i)})
			}
			r.advance(step)
			if each != nil {
				each()
			}
		}
	}
}

func walkBand(symbol, walk string, start float64) MarketBand {
	return MarketBand{Symbol: symbol, Walk: walk, AnchorStart: start, BandLo: 1000, BandHi: 1000000, MarginPct: 15}
}

// Over half an hour the BTC price never leaves 2% around its start in at least
// 95 of 100 runs, and it does move.
func TestFallbackStaysCloseOverHalfAnHour(t *testing.T) {
	const runs = 400
	inside, moved := 0, 0
	for i := 0; i < runs; i++ {
		r, elapse := newWalkRouter(0.00009, walkBand("BTC-USD", "BTC", 45000))
		r.release(false)
		far := 0.0
		elapse(30*time.Minute, func() {
			far = math.Max(far, math.Abs(r.statuses["BTC-USD"].Anchor/45000-1))
		})
		if far <= 0.02 {
			inside++
		}
		if far > 0.002 {
			moved++
		}
	}
	t.Logf("%d of %d runs stayed within 2%%, %d moved more than 0.2%%", inside, runs, moved)
	if inside < runs*95/100 {
		t.Errorf("only %d of %d runs stayed within 2%%", inside, runs)
	}
	if moved < runs*95/100 {
		t.Errorf("only %d of %d runs moved more than 0.2%%", moved, runs)
	}
}

// The walk has the volatility it is given, jumps included.
func TestWalkHasTheGivenVolatility(t *testing.T) {
	g := NewGBMSource([]GBMMarket{{Symbol: "BTC", VolPerSec: 0.00009}}, 0)
	const steps = 2000000
	sum := 0.0
	for i := 0; i < steps; i++ {
		r := g.next(0)
		sum += r * r
	}
	if got := math.Sqrt(sum / steps / 0.25); math.Abs(got/0.00009-1) > 0.03 {
		t.Fatalf("volatility per second %.3g, want 0.00009", got)
	}
}

// An event moves the price by 0.1 to 0.5 percent in all.
func TestEventSize(t *testing.T) {
	r := newRegime(45000)
	const step = 250 * time.Millisecond
	events, total := 0, 0.0
	for events < 500 {
		was := r.state
		ret := r.step("BTC", 45000, step)
		if was != regimeCalm && r.state == regimeCalm {
			events++
			if size := math.Abs(math.Expm1(total)); size < 0.001-1e-9 || size > 0.005+1e-9 {
				t.Fatalf("an event moved the price by %.3f%%", size*100)
			}
			total = 0
		}
		total += ret
	}
}

// No walk leaves the band margin, however close to it the price starts.
func TestFallbackStaysInsideTheBandMargin(t *testing.T) {
	for _, start := range []float64{1150.5, 849900} {
		r, elapse := newWalkRouter(0.00017, walkBand("BTC-USD", "BTC", start))
		r.release(false)
		touched := false
		// The walk is random: a few in a thousand stay away from the
		// edge for two hours, so it goes on until it has met it.
		for round := 0; round < 50 && !touched; round++ {
			elapse(2*time.Hour, func() {
				a := r.statuses["BTC-USD"].Anchor
				if a < 1150-1e-6 || a > 850000+1e-6 {
					t.Fatalf("price %g is outside 1150..850000", a)
				}
				touched = touched || a < 1150+1e-6 || a > 850000-1e-6
			})
		}
		if !touched {
			t.Errorf("the walk from %g never met the edge: nothing was tested", start)
		}
	}
}

// Markets of one walk have one price on the fallback, events included; other
// walks go their own way.
func TestMarketsOfOneWalkShareThePrice(t *testing.T) {
	r, elapse := newWalkRouter(0.00009,
		walkBand("BTC-USD", "BTC", 45000), walkBand("ETH-USD", "ETH", 45000), walkBand("BTC-USDT", "BTC", 45000))
	r.SetAnchor("BTC-USDT", 45100) // only one of them was saved
	r.release(false)
	if got := r.at(t, "BTC-USD").Anchor; got != 45100 {
		t.Fatalf("BTC-USD starts at %g, BTC-USDT at 45100", got)
	}
	drifted := false
	elapse(time.Hour, func() {
		usd, usdt := r.at(t, "BTC-USD"), r.at(t, "BTC-USDT")
		if usd.Anchor != usdt.Anchor || usd.Drift != usdt.Drift {
			t.Fatalf("BTC-USD %+v, BTC-USDT %+v", usd, usdt)
		}
		drifted = drifted || usd.Drift != 0
	})
	if !drifted {
		t.Fatal("no event in an hour")
	}
	if r.at(t, "ETH-USD").Anchor == r.at(t, "BTC-USD").Anchor {
		t.Fatal("ETH follows the BTC walk")
	}
}

// A market without a live price starts at the live price of its walk.
func TestLivePriceAlignsTheWalk(t *testing.T) {
	r, _ := testRouter(walkBand("BTC-USD", "BTC", 45000), walkBand("BTC-USDT", "BTC", 45000))
	r.SetAnchor("BTC-USD", 40000)
	r.consume("live", RefTick{Symbol: "BTC-USDT", Mid: 46000})
	r.release(true)
	if got := r.at(t, "BTC-USD").Anchor; got != 46000 {
		t.Fatalf("BTC-USD starts at %g", got)
	}
}
