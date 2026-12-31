package torunix

import (
	"context"
	"fmt"
	"time"
)

type headerTimerKey struct{}

// Only throughput requests get a second deadline after HTTP headers.
func downloadContext(parent context.Context, headers time.Duration) (context.Context, func()) {
	ctx, cancel := context.WithTimeout(parent, headers+5*time.Second)
	timer := time.AfterFunc(headers, cancel)
	return context.WithValue(ctx, headerTimerKey{}, timer), func() { timer.Stop(); cancel() }
}

func (g *profiles) useful(c *candidate) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	d := g.delivery
	if d == nil || c != g.active || g.broken.Load() {
		return false
	}
	n := d.bulk.Load()
	when := d.start.Add(time.Duration(n - 1))
	return n > 0 && time.Since(when) <= 30*time.Second && when.After(g.traffic.lastFailure)
}

// Recheck a live standby without promoting cached measurements. Use a
// separate probe record so a failed check cannot overwrite its last result.
func (g *profiles) rescue(ctx context.Context, old *candidate, top []*candidate, trace func(context.Context, *candidate) bool) {
	if trace == nil || old.Protocol == "tor" || !old.Limited || g.useful(old) {
		return
	}
	t, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	for _, b := range top {
		if b == old || b.Protocol == "tor" || b.live == nil || !g.eligible(b) || t.Err() != nil {
			continue
		}
		x := &candidate{parent: b, live: b.live, result: b.result, previousMS: b.MS}
		start := time.Now()
		ok := trace(t, x) && t.Err() == nil
		x.details += " | перепроверка резерва для " + old.logID()
		g.logCheck(x, 0, 0, 0, time.Since(start), ok, false)
		if !ok {
			continue
		}
		keepVerifiedLocation(b.result, &x.result)
		if !g.eligible(x) {
			continue
		}
		b.MS, b.IP, b.Country = x.MS, x.IP, x.Country
		if b.SpeedKbps == 0 {
			b.Score = b.MS
		}
		if !g.useful(old) && (!b.Limited || latencyGain(b, old) || old.uncertain && b.MS <= old.MS) {
			g.cooldown[old.ID] = time.Now().Add(30 * time.Second)
			g.selectRoute(b, fmt.Sprintf("ограниченное соединение · резерв подтверждён за %d мс", b.MS))
			return
		}
	}
}
func latencyGain(a, b *candidate) bool {
	return a.MS > 0 && b.MS > 0 && a.MS*10 <= b.MS*9 && a.Stability >= b.Stability
}

func beginDownloadBody(ctx context.Context) bool {
	timer, ok := ctx.Value(headerTimerKey{}).(*time.Timer)
	if !ok {
		return true
	}
	if !timer.Stop() {
		return false
	}
	timer.Reset(5 * time.Second)
	return true
}
