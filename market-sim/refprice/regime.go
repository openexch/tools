package refprice

import (
	"log"
	"math"
	"math/rand"
	"time"
)

// regime is the trend state machine of one walk: calm periods alternate with
// randomized pump/dump events whose drift rides ON TOP of the fallback
// source's returns, so the demo has moves to look at. An event is as large as
// an ordinary market move, not a crash. The live price is never bent by a
// regime.
type regime struct {
	state      regimeState
	drift      float64       // log-return per second while in PUMP/DUMP
	left       time.Duration // until the state changes
	anchorHome float64       // log of the price the fallback started from: distance biases event direction
}

type regimeState int

const (
	regimeCalm regimeState = iota
	regimePump
	regimeDump
)

func (s regimeState) String() string {
	switch s {
	case regimePump:
		return "pump"
	case regimeDump:
		return "dump"
	}
	return "calm"
}

// Tuning: an event moves the price by 0.1 to 0.5 percent in all, over 30 to
// 120 seconds, and comes about four times in half an hour.
const (
	calmMinSec  = 180
	calmMaxSec  = 600
	eventMinSec = 30
	eventMaxSec = 120
	eventMin    = 0.001
	eventMax    = 0.005
	// homeBias is how strongly the distance from home (log-return) turns the
	// next event back: at 1% away, 85 of 100 events go home.
	homeBias    = 40
	homeBiasMax = 0.35
)

func newRegime(home float64) *regime {
	return &regime{
		state:      regimeCalm,
		left:       jitterSec(20, calmMaxSec), // first event comes sooner
		anchorHome: math.Log(home),
	}
}

// step advances the state machine by dt and returns the event's log-return
// over it (0 when calm). anchor is the walk's current reference price.
func (r *regime) step(walk string, anchor float64, dt time.Duration) float64 {
	if r.left <= 0 {
		r.next(walk, anchor)
	}
	if r.left < dt {
		dt = r.left // an event ends exactly at its size
	}
	r.left -= dt
	return r.drift * dt.Seconds()
}

// next starts the following state: calm after an event, an event after calm.
func (r *regime) next(walk string, anchor float64) {
	if r.state != regimeCalm {
		log.Printf("[regime %s] %s over", walk, r.state)
		r.state, r.drift = regimeCalm, 0
		r.left = jitterSec(calmMinSec, calmMaxSec)
		return
	}
	// Biased back toward home so the price wanders instead of running away
	// (far above home -> dumps more likely).
	excursion := math.Log(anchor) - r.anchorHome // + = above home
	pBuy := 0.5 - clampF(excursion*homeBias, -homeBiasMax, homeBiasMax)
	size := eventMin + rand.Float64()*(eventMax-eventMin)
	r.state = regimePump
	if rand.Float64() >= pBuy {
		r.state, size = regimeDump, -size
	}
	r.left = jitterSec(eventMinSec, eventMaxSec)
	r.drift = math.Log1p(size) / r.left.Seconds()
	log.Printf("[regime %s] %s begins: %+.2f%% over %s (excursion %+.2f%%)", walk, r.state, size*100, r.left, excursion*100)
}

func jitterSec(lo, hi int) time.Duration {
	return time.Duration(lo+rand.Intn(hi-lo+1)) * time.Second
}
