package agents

import (
	"testing"
	"time"
)

// asks answers how many of a flood of requests per (market, use) a second pass
// when the callers are served in the given order for a minute.
func asks(rate float64, order []lane) map[lane]float64 {
	now := time.Unix(1700000000, 0)
	g := NewGovernor(rate, []int{1, 2, 3, 4}, 1e6, 1e6, func() time.Time { return now })
	got := map[lane]float64{}
	const seconds = 60
	for i := 0; i < 5*seconds; i++ {
		now = now.Add(200 * time.Millisecond)
		for _, l := range order {
			for k := 0; k < 50 && g.Allow(1, l.market, l.use); k++ {
				got[l]++
			}
		}
	}
	for l := range got {
		got[l] /= seconds
	}
	return got
}

// Whoever asks first cannot starve another market or the other side.
func TestBudgetIsSharedEvenly(t *testing.T) {
	var order []lane
	for m := 1; m <= 4; m++ {
		order = append(order, lane{m, QuoteBuy}, lane{m, QuoteSell})
	}
	got := asks(40, order)
	total := 0.0
	for _, l := range order {
		total += got[l]
		if got[l] < 4.5 { // an even share is 5
			t.Errorf("market %d use %d got %.1f of 5 operations a second", l.market, l.use, got[l])
		}
	}
	if total > 41 {
		t.Errorf("%.1f operations a second on a budget of 40", total)
	}
}

// What the others leave unused is not lost.
func TestUnusedShareIsLent(t *testing.T) {
	l := lane{2, QuoteSell}
	if got := asks(40, []lane{l})[l]; got < 38 || got > 41 {
		t.Errorf("a lone side got %.1f of 40 operations a second", got)
	}
}

// Takers and noise stand back when the quotes need the budget, even when they
// ask first, and run when the quotes do not.
func TestQuotesComeBeforeFlow(t *testing.T) {
	flow := lane{1, Flow}
	order := []lane{flow}
	for m := 1; m <= 4; m++ {
		order = append(order, lane{m, QuoteBuy}, lane{m, QuoteSell})
	}
	if got := asks(40, order); got[flow] > 1 {
		t.Errorf("flow got %.1f operations a second while the quotes were short", got[flow])
	}
	// One side alone catches up: it borrows what the idle ones leave.
	alone := lane{3, QuoteSell}
	if got := asks(40, []lane{flow, alone}); got[flow] > 1 || got[alone] < 38 {
		t.Errorf("flow got %.1f and the side catching up %.1f of 40 operations a second", got[flow], got[alone])
	}
	if got := asks(40, []lane{flow}); got[flow] < 38 {
		t.Errorf("flow got %.1f of an idle budget of 40", got[flow])
	}
}

// A refusal of the budget costs the bot nothing.
func TestRefusalTakesNothing(t *testing.T) {
	now := time.Unix(1700000000, 0)
	g := NewGovernor(4, []int{1}, 0, 100, func() time.Time { return now })
	for g.Allow(7, 1, QuoteBuy) {
	}
	left := g.bots[7].tokens
	for i := 0; i < 10; i++ {
		g.Allow(7, 1, QuoteBuy)
	}
	if g.bots[7].tokens != left {
		t.Fatalf("bot tokens %g, want %g", g.bots[7].tokens, left)
	}
}
