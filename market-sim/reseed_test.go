package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openexch/tools/market-sim/health"
)

func TestFailedReseedShowsInHealthUntilAPassSucceeds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &fundingState{}
	f.record(nil, time.Now())
	results := make(chan error)
	tick := make(chan time.Time)
	done := make(chan struct{})
	go func() {
		reseed(ctx, tick, func(context.Context) error { return <-results }, f)
		close(done)
	}()
	pass := func(err error) {
		tick <- time.Now()
		results <- err
	}
	// The next tick is taken only after the previous pass was recorded.
	pass(errors.New("BTC-USD has unsupported tick, lot or price bounds"))
	tick <- time.Now()
	reg := health.NewRegistry()
	ok, detail := f.state(time.Now())
	reg.Set("bot_funding", ok, detail, true)
	if healthy, _ := reg.Snapshot(2 * time.Minute); healthy || !strings.Contains(detail, "BTC-USD has unsupported tick") {
		t.Fatalf("a failed re-seed reads healthy: %v %q", ok, detail)
	}
	results <- nil
	tick <- time.Now()
	if ok, detail := f.state(time.Now()); !ok {
		t.Fatalf("not healthy after a good pass: %q", detail)
	}
	cancel()
	results <- ctx.Err()
	<-done
	if ok, detail := f.state(time.Now()); !ok {
		t.Fatalf("shutdown was recorded as a failure: %q", detail)
	}
}

func TestHangingReseedShowsInHealth(t *testing.T) {
	f := &fundingState{}
	now := time.Now()
	f.record(nil, now)
	if ok, _ := f.state(now.Add(2 * reseedEvery)); !ok {
		t.Fatal("a pass in progress reads failed")
	}
	if ok, detail := f.state(now.Add(reseedOverdue + time.Second)); ok || !strings.Contains(detail, "no re-seed completed") {
		t.Fatalf("a hanging re-seed reads healthy: %q", detail)
	}
}
