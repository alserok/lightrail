package ratelimit

import (
	"testing"
	"time"

	"github.com/alserok/lightrail/internal/config"
)

func TestLimiterBurstRefillAndKeys(t *testing.T) {
	limiter := New(&config.RateLimit{RequestsPerSecond: 2, Burst: 2})
	if limiter == nil {
		t.Fatal("New() = nil")
	}
	now := time.Unix(1_700_000_000, 0)
	limiter.now = func() time.Time { return now }

	for i := 0; i < 2; i++ {
		if !limiter.Allow("tenant-a") {
			t.Fatalf("Allow() call %d = false, want true within burst", i)
		}
	}
	if limiter.Allow("tenant-a") {
		t.Fatal("Allow() exceeded burst = true, want false")
	}
	if !limiter.Allow("tenant-b") {
		t.Fatal("tenant-b should have an independent bucket")
	}
	now = now.Add(500 * time.Millisecond)
	if !limiter.Allow("tenant-a") {
		t.Fatal("Allow() after refill = false, want true")
	}
}

func TestNilLimiterAllows(t *testing.T) {
	var limiter *Limiter
	if !limiter.Allow("") {
		t.Fatal("nil limiter should allow")
	}
	if New(&config.RateLimit{RequestsPerSecond: 0}) != nil {
		t.Fatal("New(rps=0) should be nil")
	}
}
