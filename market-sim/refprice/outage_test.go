package refprice

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func testOutageLog(streams int) (*outageLog, *time.Time, *[]string) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var lines []string
	o := newOutageLog("binance", streams)
	o.now = func() time.Time { return now }
	o.warnf = func(format string, args ...any) { lines = append(lines, "W "+fmt.Sprintf(format, args...)) }
	o.infof = func(format string, args ...any) { lines = append(lines, "I "+fmt.Sprintf(format, args...)) }
	return o, &now, &lines
}

// Ten streams failing every 5 s for two and a half hours, then all back.
func TestAnOutageIsOneWarningAReminderAnHourAndOneLineBack(t *testing.T) {
	o, now, lines := testOutageLog(10)
	err := errors.New("dial error: network is unreachable")
	for at := 0; at < 9000; at += 5 {
		for s := 0; s < 10; s++ {
			o.failed(fmt.Sprintf("s%d", s), err)
		}
		*now = now.Add(5 * time.Second)
	}
	for s := 0; s < 10; s++ {
		o.delivered(fmt.Sprintf("s%d", s))
	}
	want := []string{
		"W [refprice/binance] price feed away: s0: dial error: network is unreachable; retrying",
		"W [refprice/binance] price feed still away after 1h0m0s: 7201 failed tries, 10 of 10 streams down; last s0: dial error: network is unreachable",
		"W [refprice/binance] price feed still away after 2h0m0s: 14401 failed tries, 10 of 10 streams down; last s0: dial error: network is unreachable",
		"I [refprice/binance] price feed back after 2h30m0s (18000 failed tries)",
	}
	if !reflect.DeepEqual(*lines, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(*lines, "\n"), strings.Join(want, "\n"))
	}
	// the next outage starts its own count
	o.failed("s3", errors.New("read error: eof"))
	o.delivered("s3")
	if n := len(*lines); n != 6 || !strings.Contains((*lines)[5], "(1 failed tries)") {
		t.Fatalf("second outage: %q", (*lines)[4:])
	}
}

func TestAFeedThatConnectsAtOnceIsOneLine(t *testing.T) {
	o, _, lines := testOutageLog(2)
	o.delivered("a")
	o.delivered("b")
	o.delivered("a")
	if want := []string{"I [refprice/binance] price feed connected: 2 streams"}; !reflect.DeepEqual(*lines, want) {
		t.Fatalf("got %q", *lines)
	}
}

// The source itself against a server that refuses every stream, then serves: one warning, one line back.
func TestBinanceSourceLogsOneOutage(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		conn.Close() // accepted and dropped at once
	}))
	defer srv.Close()
	b := NewBinanceSource("ws"+strings.TrimPrefix(srv.URL, "http"), []BinanceMarket{
		{Symbol: "BTC-USD", BinanceSym: "btcusdt"}, {Symbol: "ETH-USD", BinanceSym: "ethusdt"}})
	b.Start()
	time.Sleep(1500 * time.Millisecond) // two rounds of the four streams (1 s apart)
	b.Stop()
	if got := out.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "price feed away") {
		t.Fatalf("got\n%s", got)
	}
}
