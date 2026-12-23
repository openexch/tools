package refprice

import (
	"sync"
	"time"

	"github.com/openexch/tools/market-sim/logline"
)

// reminderEvery is how often an outage that goes on is logged again.
const reminderEvery = time.Hour

// outageLog logs the connection state of a feed of several streams as one thing: one warning when a stream first
// fails, one reminder an hour while any stream is down, one line when every stream delivers again. A stream is up
// when it delivers a message, not when it connects, so one that connects and drops at once stays one outage.
type outageLog struct {
	feed    string
	streams int
	now     func() time.Time
	warnf   func(format string, args ...any)
	infof   func(format string, args ...any)

	mu       sync.Mutex
	up, down map[string]bool
	since    time.Time // zero: no outage
	lastLine time.Time
	tries    int
	reported bool // the feed was reported connected or back once
}

func newOutageLog(feed string, streams int) *outageLog {
	return &outageLog{feed: feed, streams: streams, now: time.Now, warnf: logline.Warnf, infof: logline.Infof,
		up: map[string]bool{}, down: map[string]bool{}}
}

// failed records a failed dial or a lost connection of stream.
func (o *outageLog) failed(stream string, err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := o.now()
	delete(o.up, stream)
	o.down[stream] = true
	o.tries++
	switch {
	case o.since.IsZero():
		o.since, o.lastLine, o.tries = now, now, 1
		o.warnf("[refprice/%s] price feed away: %s: %v; retrying", o.feed, stream, err)
	case now.Sub(o.lastLine) >= reminderEvery:
		o.lastLine = now
		o.warnf("[refprice/%s] price feed still away after %s: %d failed tries, %d of %d streams down; last %s: %v",
			o.feed, now.Sub(o.since).Round(time.Second), o.tries, len(o.down), o.streams, stream, err)
	}
}

// delivered records that stream delivers messages.
func (o *outageLog) delivered(stream string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.up[stream] = true
	delete(o.down, stream)
	switch {
	case !o.since.IsZero() && len(o.down) == 0:
		o.infof("[refprice/%s] price feed back after %s (%d failed tries)", o.feed,
			o.now().Sub(o.since).Round(time.Second), o.tries)
		o.since, o.reported = time.Time{}, true
	case o.since.IsZero() && !o.reported && len(o.up) == o.streams:
		o.infof("[refprice/%s] price feed connected: %d streams", o.feed, o.streams)
		o.reported = true
	}
}
