package admin

import (
	"fmt"
	"testing"
	"time"
)

func TestLoginRateLimiterBoundedCap(t *testing.T) {
	l := newLoginRateLimiter(5, time.Minute)
	l.maxEntries = 32
	for i := 0; i < 100; i++ {
		l.recordFailure(fmt.Sprintf("198.51.100.%d", i))
	}
	l.mu.Lock()
	got := len(l.failures)
	l.mu.Unlock()
	if got > 32 {
		t.Fatalf("loginRateLimiter map size = %d, want <= 32", got)
	}
}
