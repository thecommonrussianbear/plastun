package torunix

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Keep only a small, short-lived in-memory sample. Never persist destinations.
type trafficWindow struct {
	since                    time.Time
	lastFailure, lastSuccess time.Time
	first                    string
	failed, received         int
	multiple                 bool
}

// Each route selection gets a separate clock. A late read on a retired
// connection cannot make its replacement look healthy, even for the same ID.
// Only the application dial path supplies this clock, never a probe.
type deliveryClock struct {
	vpnID string
	start time.Time
	first atomic.Int64
	last  atomic.Int64
	bulk  atomic.Int64
}

func (d *deliveryClock) received() {
	if d == nil {
		return
	}
	// Refresh long-lived downloads without locking on every packet.
	now := time.Since(d.start).Nanoseconds() + 1
	last := d.last.Load()
	if last == 0 {
		d.first.CompareAndSwap(0, now)
	}
	if last == 0 || now-last >= int64(time.Second) {
		d.last.CompareAndSwap(last, now)
	}
}

func (g *profiles) recentTraffic(c *candidate) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if c == nil || g.active != c || g.delivery == nil || g.broken.Load() {
		return false
	}
	n := g.delivery.last.Load()
	if n == 0 {
		return false
	}
	when := g.delivery.start.Add(time.Duration(n - 1))
	return time.Since(when) <= 30*time.Second && when.After(g.traffic.lastFailure)
}

func (g *profiles) keepDuringOutage(c *candidate) bool {
	if c == nil || c != g.active || c.live == nil || c.Protocol == "tor" || g.broken.Load() || !g.eligible(c) {
		return false
	}
	failures := g.failures.Load()
	recent := g.recentTraffic(c)
	if c.Limited && (c.confirmed || !c.uncertain || failures >= 3) && !g.useful(c) {
		return false
	}
	if c.confirmed || !c.uncertain {
		// Three silent closes can also be a block on the control sites.
		// Require positive live evidence for this narrow exception.
		if !c.onlyEOF || !recent {
			return false
		}
		c.confirmed, c.uncertain = false, true
	}
	if recent {
		// A long-running transfer can demonstrate recovery even if no new
		// connection was opened. Never clear a newer failure or a burst.
		g.failures.CompareAndSwap(failures, 0)
		c.details += " | маршрут сохранён · приложения получали данные за последние 30 с"
	} else if failures < 3 {
		c.details += " | маршрут сохранён до перепроверки · нет подтверждения обрыва"
	} else {
		return false
	}
	return !g.broken.Load()
}

// Never infer a new location from user traffic. Carry metadata only on an
// already verified route if the new check could not resolve its location.
func keepVerifiedLocation(previous result, current *result) {
	if previous.ID != current.ID || current.Country != "" || current.IP != "" && current.IP != previous.IP {
		return
	}
	current.IP, current.Country = previous.IP, previous.Country
}

func (g *profiles) observe(c *candidate, host string, success bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active != c {
		return
	}
	w := &g.traffic
	now := time.Now()
	if now.Sub(w.since) > 10*time.Second {
		*w = trafficWindow{since: now, lastSuccess: w.lastSuccess}
		g.failures.Store(0)
	}
	if success {
		w.received++
		w.lastSuccess = now
		g.failures.Store(0)
		return
	}
	if w.first == "" {
		w.first = host
	} else if host != "" && host != w.first {
		w.multiple = true
	}
	w.failed++
	w.lastFailure = now
	// Let the first read after a failure refresh the delivery clock even
	// within its one-second throttle. Preserve concurrent later deliveries.
	if d := g.delivery; d != nil {
		if n := d.last.Load(); n > 0 && n-1 <= now.Sub(d.start).Nanoseconds() {
			d.last.CompareAndSwap(n, 0)
		}
	}
	// One busy destination cannot disqualify a working tunnel. Require a
	// burst across different destinations, even if a control URL still works.
	if w.multiple && w.failed >= 3 && w.failed > 2*w.received {
		g.broken.Store(true)
	}
	if g.failures.Add(1) == 3 || g.broken.Load() {
		select {
		case g.checkNow <- struct{}{}:
		default:
		}
	}
}

// Opening a socket is not evidence of successful transfer. Count at most
// one result per flow and ignore an ordinary EOF after delivering data.
type observedConn struct {
	*poolConn
	delivery *deliveryClock
	bytes    atomic.Int64
	first    sync.Once
	report   func(bool)
}

func (c *observedConn) Read(b []byte) (int, error) {
	n, err := c.poolConn.Read(b)
	if n > 0 {
		c.delivery.received()
		if c.delivery != nil && c.bytes.Add(int64(n)) >= 16384 {
			c.bytes.Store(0)
			now := time.Since(c.delivery.start).Nanoseconds() + 1
			c.delivery.bulk.Store(now)
		}
		c.first.Do(func() { c.report(true) })
	} else if streamEnded(err) {
		c.first.Do(func() { c.report(false) })
	}
	return n, err
}

func failureClass(err error) string {
	var dns *net.DNSError
	var ne net.Error
	var cert *tls.CertificateVerificationError
	var ca x509.UnknownAuthorityError
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "отказ в соединении"
	case errors.Is(err, syscall.ECONNRESET):
		return "сброс соединения"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "сеть недоступна"
	case errors.As(err, &dns):
		return "DNS"
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout():
		return "таймаут"
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return "EOF"
	case errors.As(err, &cert) || errors.As(err, &ca):
		return "TLS"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "tls:"), strings.Contains(msg, "x509:"):
		return "TLS"
	case strings.Contains(msg, "authentication failed"), strings.Contains(msg, "unauthorized"), strings.Contains(msg, "invalid password"), strings.Contains(msg, "authentication rejected"):
		return "авторизация"
	case strings.Contains(msg, "eof"):
		return "EOF"
	}
	return "сервер недоступен"
}

func (c *observedConn) Write(b []byte) (int, error) {
	n, err := c.poolConn.Write(b)
	if streamEnded(err) {
		c.first.Do(func() { c.report(false) })
	}
	return n, err
}

func streamEnded(err error) bool {
	return err != nil && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE))
}

// Consume the evidence once. A second burst without new application data
// cannot be rescued by successful control requests alone.
func (g *profiles) beginBurstRecheck(c *candidate) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active != c || !g.broken.Load() || g.traffic.lastSuccess.IsZero() || time.Since(g.traffic.lastSuccess) > 10*time.Second {
		return false
	}
	g.traffic = trafficWindow{}
	g.failures.Store(0)
	g.broken.Store(false)
	return true
}

func (d *deliveryClock) proven(id string) bool {
	if d == nil || d.vpnID != id || id == "" {
		return false
	}
	first := d.first.Load()
	return first > 0 && d.last.Load()-first > int64(15*time.Minute)
}
