package gates

import (
	"context"
	"sync"
)

type fullGateCacheCtxKey struct{}

// FullGateCacheRecorder tracks passing verify-full lane statuses across concurrent workers
// for a single (tree_hash, config_digest, tier) tuple.
type FullGateCacheRecorder struct {
	mu           sync.Mutex
	TreeHash     string
	ConfigDigest string
	Tier         int
	passed       map[string]string
}

// NewFullGateCacheRecorder initializes a thread-safe cache recorder seeded with prior passed lanes.
func NewFullGateCacheRecorder(treeHash, configDigest string, tier int, seed map[string]string) *FullGateCacheRecorder {
	p := make(map[string]string, len(seed))
	for k, v := range seed {
		p[k] = v
	}
	return &FullGateCacheRecorder{
		TreeHash:     treeHash,
		ConfigDigest: configDigest,
		Tier:         tier,
		passed:       p,
	}
}

// WithFullGateCache attaches a FullGateCacheRecorder to ctx.
func WithFullGateCache(ctx context.Context, rec *FullGateCacheRecorder) context.Context {
	if rec == nil {
		return ctx
	}
	return context.WithValue(ctx, fullGateCacheCtxKey{}, rec)
}

// FullGateCacheFromContext returns the active FullGateCacheRecorder from ctx, if any.
func FullGateCacheFromContext(ctx context.Context) *FullGateCacheRecorder {
	if ctx == nil {
		return nil
	}
	rec, _ := ctx.Value(fullGateCacheCtxKey{}).(*FullGateCacheRecorder)
	return rec
}

// Get returns a cached passing status for lane, if present.
func (c *FullGateCacheRecorder) Get(lane string) (string, bool) {
	if c == nil {
		return "", false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.passed[lane]
	return v, ok
}

// Set records a passing status for lane.
func (c *FullGateCacheRecorder) Set(lane, status string) {
	if c == nil || lane == "" || status == "" {
		return
	}
	c.mu.Lock()
	c.passed[lane] = status
	c.mu.Unlock()
}

// Snapshot returns a copy of all cached passing lanes.
func (c *FullGateCacheRecorder) Snapshot() map[string]string {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.passed) == 0 {
		return nil
	}
	out := make(map[string]string, len(c.passed))
	for k, v := range c.passed {
		out[k] = v
	}
	return out
}
