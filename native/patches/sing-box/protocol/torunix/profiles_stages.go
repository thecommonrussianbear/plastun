package torunix

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"time"
)

// Callbacks can run after RoundTrip returns. Record only timings and stages,
// never raw addresses, certificate subjects, redirects or remote error text.
type requestTimes struct {
	firstWrite, firstRead                   atomic.Int64
	start                                   time.Time
	tcpStart, tcpOK, dial, tls, sent, first atomic.Int64
	status, size                            int
	version                                 atomic.Uint32
}

func (t *requestTimes) stamp(slot *atomic.Int64) {
	// 0 means unknown, even when a simulated connection finishes immediately.
	slot.CompareAndSwap(0, time.Since(t.start).Nanoseconds()+1)
}

func (t *requestTimes) outer() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
			if err == nil {
				t.version.Store(uint32(cs.Version))
			}
		},
		GotConn: func(httptrace.GotConnInfo) { t.stamp(&t.tls) },
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				t.stamp(&t.sent)
			}
		},
		GotFirstResponseByte: func() { t.stamp(&t.first) },
	}
}

func (t *requestTimes) inner() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		ConnectStart: func(network, _ string) {
			if strings.HasPrefix(network, "tcp") {
				t.stamp(&t.tcpStart)
			}
		},
		ConnectDone: func(network, _ string, err error) {
			if strings.HasPrefix(network, "tcp") && err == nil {
				t.stamp(&t.tcpOK)
			}
		},
	}
}

func (t *requestTimes) describe() string {
	var parts []string
	// All offsets are measured from the beginning of this service request.
	step := func(label string, mark *atomic.Int64) {
		if n := mark.Load(); n > 0 {
			parts = append(parts, fmt.Sprintf("%s +%dмс", label, (n-1)/1e6))
		}
	}
	step("TCP", &t.tcpOK)
	step("канал", &t.dial)
	step("запись в канал", &t.firstWrite)
	step("данные из канала", &t.firstRead)
	version := "TLS"
	if v := t.version.Load(); v != 0 {
		version = tls.VersionName(uint16(v))
	}
	step(version, &t.tls)
	step("GET", &t.sent)
	step("первый байт", &t.first)
	if t.status != 0 {
		parts = append(parts, fmt.Sprintf("HTTP %d · прочитано %d Б", t.status, t.size))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " → ") + " · "
}

func (t *requestTimes) failure(err error) string {
	// A proxy adapter can return before its first payload. TLS here means
	// the outer HTTPS handshake was in progress, not that the peer is at fault.
	stage := "туннель"
	var op *net.OpError
	var dns *net.DNSError
	switch {
	case t.sent.Load() != 0:
		stage = "заголовки"
	case t.tls.Load() != 0:
		stage = "запрос"
	case t.dial.Load() != 0:
		stage = "TLS"
	case errors.As(err, &dns):
		return "DNS " + dnsReason(err)
	case t.tcpOK.Load() != 0:
		stage = "туннель"
	case t.tcpStart.Load() != 0 || errors.As(err, &op) && op.Op == "dial" && strings.HasPrefix(op.Net, "tcp"):
		stage = "TCP"
	}
	return stage + " " + probeError(err)
}

func dnsReason(err error) string {
	var dns *net.DNSError
	switch {
	case err == nil:
		return "нет адресов"
	case errors.As(err, &dns) && dns.IsNotFound:
		return "имя не найдено"
	case errors.Is(err, context.DeadlineExceeded) || dns != nil && dns.Timeout():
		return "таймаут"
	case dns != nil && dns.Temporary():
		return "временная ошибка"
	default:
		return "ошибка разрешения имени"
	}
}

func probeError(err error) string {
	var host x509.HostnameError
	var ca x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var record tls.RecordHeaderError
	switch {
	case errors.Is(err, context.Canceled):
		return "отменено"
	case errors.As(err, &host):
		return "имя не совпадает с сертификатом"
	case errors.As(err, &ca):
		return "неизвестный центр сертификации"
	case errors.As(err, &invalid):
		if invalid.Reason == x509.Expired {
			return "сертификат вне срока действия"
		}
		return "сертификат недействителен"
	case errors.As(err, &record):
		return "некорректный ответ TLS"
	}
	why := failureClass(err)
	switch why {
	case "TLS":
		return "ошибка согласования TLS"
	case "сервер недоступен":
		return "неуточнённая ошибка соединения"
	}
	return why
}

// Treat only explicit, pre-HTTPS failures as hard evidence.
func hardProbeFailure(reason string) bool {
	stage, why, ok := strings.Cut(reason, " ")
	if !ok || stage != "туннель" && stage != "TCP" {
		return false
	}
	switch why {
	case "отказ в соединении", "авторизация", "EOF", "сброс соединения":
		return true
	}
	return false
}

func setupError(err error) string {
	text := strings.ToLower(err.Error())
	for _, field := range []string{"uuid", "fingerprint", "public key", "short id", "flow", "alpn", "cipher", "transport", "tls", "password"} {
		if strings.Contains(text, field) {
			return "проверьте параметр " + field
		}
	}
	return "ошибка инициализации протокола"
}

// DialEarlyConn may send the proxy request only when HTTPS starts.
// Observe successful I/O at the tunnel boundary without copying any bytes.
type probeIOConn struct {
	net.Conn
	times *requestTimes
}

func (c *probeIOConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.times.firstWrite.Load() == 0 {
		c.times.stamp(&c.times.firstWrite)
	}
	return n, err
}
func (c *probeIOConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.times.firstRead.Load() == 0 {
		c.times.stamp(&c.times.firstRead)
	}
	return n, err
}
