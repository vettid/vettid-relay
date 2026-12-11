package relayclient

import (
	"errors"
	"fmt"
	"math"
	"testing"
	"time"
)

// The wait before the next attempt: a retry_after of 1 to
// MaxRetrySleepSeconds seconds is waited out (plus at most 250 ms of
// jitter), none or a negative one is the backoff, and a longer one, however large, is not
// waited at all (never an overflowed wait).
func TestRetryWait(t *testing.T) {
	if MaxRetrySleepSeconds != 30 {
		t.Fatalf("MaxRetrySleepSeconds %d, want 30", MaxRetrySleepSeconds)
	}
	minBackoff, maxBackoff := 250*time.Millisecond, 250*time.Millisecond<<1 // attempt 1
	for _, c := range []struct {
		s      int
		ok     bool
		lo, hi time.Duration
	}{
		{math.MaxInt, false, 0, 0},
		{math.MaxInt64 / int(time.Second), false, 0, 0},
		{1 << 40, false, 0, 0},
		{3600, false, 0, 0},
		{31, false, 0, 0},
		{30, true, 30 * time.Second, 30*time.Second + 250*time.Millisecond},
		{1, true, time.Second, time.Second + 250*time.Millisecond},
		{0, true, minBackoff, maxBackoff},
		{-1, true, minBackoff, maxBackoff},
		{math.MinInt, true, minBackoff, maxBackoff},
	} {
		t.Run(fmt.Sprint(c.s), func(t *testing.T) {
			wait, ok := retryWait(&Error{Status: 429, Code: "rate_limited", RetryAfter: c.s}, 1)
			if ok != c.ok || wait < c.lo || wait > c.hi {
				t.Fatalf("retryWait = %v, %v; want %v in [%v, %v]", wait, ok, c.ok, c.lo, c.hi)
			}
		})
	}
	// Not a relay error (a transport error): the backoff.
	if wait, ok := retryWait(errors.New("connection reset"), 1); !ok || wait < minBackoff || wait > maxBackoff {
		t.Fatalf("transport: %v, %v", wait, ok)
	}
}
