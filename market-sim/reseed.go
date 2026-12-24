package main

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/openexch/tools/market-sim/logline"
)

const (
	reseedEvery = 3 * time.Minute
	// A pass that hangs reads as failed: two passes were due and none ended.
	reseedOverdue = 3 * reseedEvery
)

// fundingState is the outcome of the last completed funding pass. The passes
// are further apart than the health staleness limit, so the check is
// published from here on every health tick, not when a pass ends.
type fundingState struct {
	mu  sync.Mutex
	at  time.Time
	err error
}

func (f *fundingState) record(err error, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.at, f.err = now, err
}

// state is the bot_funding check: the last pass succeeded and is not overdue.
func (f *fundingState) state(now time.Time) (bool, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.err != nil:
		return false, fmt.Sprintf("re-seed failed %s: %v", frameAge(f.at, now), f.err)
	case now.Sub(f.at) > reseedOverdue:
		return false, fmt.Sprintf("no re-seed completed, last one %s", frameAge(f.at, now))
	}
	return true, "last pass " + frameAge(f.at, now)
}

// reseed runs one funding pass on every tick until ctx ends. A failed pass
// is logged, kept for the health check and tried again on the next tick.
func reseed(ctx context.Context, tick <-chan time.Time, pass func(context.Context) error, f *fundingState) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			err := pass(ctx)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				logline.Errorf("[run] re-seed: %v", err)
			}
			f.record(err, time.Now())
		}
	}
}
