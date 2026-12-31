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
	"syscall"
	"time"
)

// Keep only a small, short-lived in-memory sample. Never persist destinations.
type trafficWindow struct {
	since            time.Time
	first            string
	failed, received int
	multiple         bool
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
		*w = trafficWindow{since: now}
		g.failures.Store(0)
	}
	if success {
		w.received++
		g.failures.Store(0)
		return
	}
	if w.first == "" {
		w.first = host
	} else if host != "" && host != w.first {
		w.multiple = true
	}
	w.failed++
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
	first  sync.Once
	report func(bool)
}

func (c *observedConn) Read(b []byte) (int, error) {
	n, err := c.poolConn.Read(b)
	if n > 0 {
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
