// Package ratelimit implements a small per-rule token bucket limiter.
package ratelimit

import (
	"sync"
	"time"

	"github.com/alserok/lightrail/internal/config"
)

// Limiter enforces a token bucket per key. It is safe for concurrent use.
type Limiter struct {
	rps   float64
	burst float64
	now   func() time.Time
	mu    sync.Mutex
	state map[string]*bucket
}

type bucket struct {
	tokens   float64
	updated  time.Time
	lastSeen time.Time
}

// New builds a limiter from cfg. A nil cfg yields a nil limiter whose Allow
// always returns true.
func New(cfg *config.RateLimit) *Limiter {
	if cfg == nil || cfg.RequestsPerSecond <= 0 {
		return nil
	}
	burst := float64(cfg.Burst)
	if burst < 1 {
		burst = 1
	}
	return &Limiter{
		rps:   cfg.RequestsPerSecond,
		burst: burst,
		now:   time.Now,
		state: make(map[string]*bucket),
	}
}

// Allow consumes one token for key. A nil limiter allows everything.
func (l *Limiter) Allow(key string) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	if len(l.state) > 4096 {
		cutoff := now.Add(-10 * time.Minute)
		for k, b := range l.state {
			if b.lastSeen.Before(cutoff) {
				delete(l.state, k)
			}
		}
	}
	b, ok := l.state[key]
	if !ok {
		b = &bucket{tokens: l.burst, updated: now}
		l.state[key] = b
	}
	elapsed := now.Sub(b.updated).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rps
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.updated = now
	}
	b.lastSeen = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
