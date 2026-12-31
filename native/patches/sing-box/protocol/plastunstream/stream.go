// Socket-only adaptation of the compatible TCP path in Igor Krauch's
// Igareck AntiDPI (PacketCommand.tcpArgs, revision 414485f8). No fake data,
// privileged network, external helper or listening socket.
package plastunstream

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	tf "github.com/sagernet/sing-box/common/tlsfragment"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type Options struct {
	Opaque     bool `json:"opaque,omitempty"`
	Standalone bool `json:"standalone,omitempty"`
}

var snapshot = func(net.Conn) string { return "" }
var firstSegment = func(net.Conn, []byte) (int, error, bool) { return 0, nil, false }

func facebookHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == "facebook.com" || strings.HasSuffix(host, ".facebook.com") || host == "fbcdn.net" || strings.HasSuffix(host, ".fbcdn.net")
}

// Keep separate generations for page and CDN connections. No browsing
// history, credentials or user bytes are retained. Never replay a write.
type selection struct{ generation atomic.Uint64 }

func (s *selection) apply(c *firstRecord, cellular bool) {
	token := s.generation.Load()
	slot := token % 4
	if cellular && slot < 2 {
		slot = 1 - slot
	}
	c.segment = slot == 0 || slot == 2
	c.records = token%4 < 2
	c.independent = slot == 1
	c.outcome = func(reply bool) {
		step := uint64(1)
		if reply {
			step = 4
		}
		s.generation.CompareAndSwap(token, token+step)
	}
}

// Only the outer TLS connection is routed through this transport in VPN
// mode. Keep failures isolated by proxy endpoint and physical network.
type endpoint struct {
	address M.Socksaddr
	mobile  bool
}
type transport struct {
	opaque  bool
	vpnMu   sync.Mutex
	vpn     map[endpoint]*selection
	choices [2]selection
	outbound.Adapter
	standalone bool
	ctx        context.Context
	direct     adapter.Outbound
	logger     log.ContextLogger
}

func (t *transport) vpnChoice(d M.Socksaddr, mobile bool) *selection {
	t.vpnMu.Lock()
	defer t.vpnMu.Unlock()
	key := endpoint{d, mobile}
	if s := t.vpn[key]; s != nil {
		return s
	}
	if t.vpn == nil {
		t.vpn = make(map[endpoint]*selection)
	}
	if len(t.vpn) >= 2048 {
		for old := range t.vpn {
			delete(t.vpn, old)
			break
		}
	}
	s := new(selection)
	t.vpn[key] = s
	return s
}
func Register(registry *outbound.Registry) {
	outbound.Register[Options](registry, "plastun-stream", func(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, opt Options) (adapter.Outbound, error) {
		return &transport{opaque: opt.Opaque, standalone: opt.Standalone, Adapter: outbound.NewAdapter("plastun-stream", tag, []string{N.NetworkTCP}, []string{"direct"}), ctx: ctx, logger: logger}, nil
	})
}
func (t *transport) Start(stage adapter.StartStage, _ *adapter.Scope) error {
	if stage == adapter.StartStateStart {
		t.direct, _ = service.FromContext[adapter.OutboundManager](t.ctx).Outbound("direct")
		if t.direct == nil {
			return os.ErrInvalid
		}
	}
	return nil
}
func (t *transport) DialContext(ctx context.Context, network string, d M.Socksaddr) (net.Conn, error) {
	if t.direct == nil || N.NetworkName(network) != N.NetworkTCP {
		return nil, os.ErrInvalid
	}
	start := time.Now()
	t.logger.InfoContext(ctx, "stream dial")
	c, err := t.direct.DialContext(ctx, network, d)
	if err != nil {
		return nil, err
	}
	elapsed := time.Since(start)
	family := "unknown"
	if addr, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		family = "IPv6"
		if addr.IP.To4() != nil {
			family = "IPv4"
		}
	}
	delay := min(max(elapsed, 15*time.Millisecond), 120*time.Millisecond)
	t.logger.InfoContext(ctx, "stream connected ", family, " ms=", elapsed.Milliseconds(), " gap=", delay.Milliseconds())
	wrapped := &firstRecord{Conn: c, records: true, delay: delay, event: func(stage string) {
		t.logger.InfoContext(ctx, "stream ", stage, " ms=", time.Since(start).Milliseconds())
	}}
	if t.opaque {
		wrapped.opaque = true
		wrapped.mark("Shadowsocks TCP")
		return wrapped, nil
	}
	if !t.standalone {
		mobile := t.cellular()
		t.vpnChoice(d, mobile).apply(wrapped, mobile)
		if mobile {
			wrapped.mark("VPN mobile")
		} else {
			wrapped.mark("VPN fixed")
		}
	} else if d.Port == 443 && facebookHost(d.Fqdn) {
		index := 0
		if strings.HasSuffix(strings.ToLower(strings.TrimSuffix(d.Fqdn, ".")), "fbcdn.net") {
			index = 1
		}
		mobile := t.cellular()
		if mobile {
			wrapped.mark("mobile")
		}
		t.choices[index].apply(wrapped, mobile)
	}
	return wrapped, nil
}
func (t *transport) cellular() bool {
	nm := service.FromContext[adapter.NetworkManager](t.ctx)
	if nm == nil || nm.InterfaceMonitor() == nil {
		return false
	}
	i := nm.InterfaceMonitor().DefaultInterface()
	if i == nil {
		return false
	}
	for _, n := range nm.NetworkInterfaces() {
		if n.Index == i.Index {
			switch n.Type {
			case C.InterfaceTypeCellular:
				return true
			case C.InterfaceTypeWIFI, C.InterfaceTypeEthernet:
				return false
			}
		}
	}
	return strings.HasPrefix(i.Name, "rmnet") || strings.HasPrefix(i.Name, "ccmni")
}
func (t *transport) InterfaceUpdated(context.Context) {
	t.vpnMu.Lock()
	t.vpn = nil
	t.vpnMu.Unlock()
	for i := range t.choices {
		state := &t.choices[i].generation
		for {
			v := state.Load()
			if state.CompareAndSwap(v, (v/4+1)*4) {
				break
			}
		}
	}
}
func (*transport) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

type firstRecord struct {
	opaque bool
	net.Conn
	outcome     func(bool)
	attempted   atomic.Bool
	settled     atomic.Bool
	reads       atomic.Int32
	writes      int
	mu          sync.Mutex
	independent bool
	segment     bool
	records     bool
	once        sync.Once
	delay       time.Duration
	event       func(string)
	started     bool
	prefix      []byte
}

func (c *firstRecord) mark(stage string) {
	if c.event != nil {
		c.event(stage)
	}
}
func (c *firstRecord) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if c.event != nil && c.reads.Load() < 4 && c.reads.Add(1) <= 4 {
		c.mark("rx bytes=" + strconv.Itoa(n))
	}
	if n > 0 || err != nil {
		c.once.Do(func() {
			c.settled.Store(true)
			if c.outcome != nil && c.attempted.Load() {
				c.outcome(n > 0)
			}
			if n > 0 {
				c.mark("reply")
			} else {
				c.mark("read failed")
			}
		})
	}
	return n, err
}
func WrapRecords(c net.Conn) net.Conn { return &firstRecord{Conn: c, records: true} }
func Wrap(c net.Conn) net.Conn        { return &firstRecord{Conn: c} }

// Preserve application bytes. Incomplete records and connections with no
// usable DNS name pass through without buffering or changing write semantics.
func middle(b []byte) int {
	if len(b) < 9 || b[0] != 22 || b[1] != 3 || b[5] != 1 {
		return 0
	}
	endRecord := 5 + int(binary.BigEndian.Uint16(b[3:5]))
	if endRecord < 9 || endRecord > len(b) {
		return 0
	}
	s := tf.IndexTLSServerName(b[:endRecord])
	if s == nil {
		return 0
	}
	name := strings.TrimSuffix(s.ServerName, ".")
	end := strings.LastIndexByte(name, '.')
	if end <= 0 {
		return 0
	}
	start := strings.LastIndexByte(name[:end], '.') + 1
	if start >= end {
		return 0
	}
	pos := s.Index + start + max(1, (end-start)/2)
	if pos <= 1 || pos >= len(b) {
		return 0
	}
	return pos
}
func (c *firstRecord) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(b) > 0 && c.event != nil && c.writes < 4 {
		c.writes++
		c.mark("tx bytes=" + strconv.Itoa(len(b)))
	}
	if c.started || len(b) == 0 {
		return c.Conn.Write(b)
	}
	// Shadowsocks has no ClientHello. Do not parse or modify its ciphertext.
	if c.opaque {
		c.started = true
		if len(b) <= 1 {
			return c.Conn.Write(b)
		}
		n, err := c.Conn.Write(b[:1])
		if err != nil {
			return n, err
		}
		if n != 1 {
			return n, io.ErrShortWrite
		}
		time.Sleep(c.delay)
		m, err := c.Conn.Write(b[1:])
		if err == nil && m != len(b)-1 {
			err = io.ErrShortWrite
		}
		return n + m, err
	}
	// Keep only a copy for parsing. Forward each write immediately even
	// when the application waits for a reply before sending more.
	offset := len(c.prefix)
	header := b
	if offset > 0 {
		header = append(c.prefix, b[:min(len(b), 16389-offset)]...)
	}
	c.prefix = nil
	c.started = true
	if header[0] != 22 || (len(header) > 1 && header[1] != 3) || (len(header) > 5 && header[5] != 1) {
		return c.Conn.Write(b)
	}
	size := 5
	if len(header) >= 5 {
		size += int(binary.BigEndian.Uint16(header[3:5]))
		if size < 9 || size > 16389 {
			return c.Conn.Write(b)
		}
	}
	var cuts []int
	if len(header) < size {
		c.started = false
		if offset == 0 {
			c.prefix = append([]byte(nil), header...)
		} else {
			c.prefix = header
		}
	} else {
		pos := middle(header)
		if pos == 0 {
			c.mark("no SNI")
			return c.Conn.Write(b)
		}
		c.attempted.Store(true)
		if c.outcome != nil && c.event != nil {
			for _, d := range []time.Duration{time.Second, 4 * time.Second} {
				time.AfterFunc(d, func() {
					if !c.settled.Load() {
						c.mark(snapshot(c.Conn))
					}
				})
			}
		}
		if c.segment && !c.records && offset == 0 {
			if n, err, used := firstSegment(c.Conn, b); used {
				c.mark("first segment")
				return n, err
			}
		}
		if c.independent && offset == 0 && c.records {
			if s := tf.IndexTLSServerName(header[:size]); s != nil && s.Index > 5 && s.Index+1 < pos {
				c.mark("independent cuts")
				return c.writeIndependent(b, size, s.Index+1, pos)
			}
		}
		if c.segment && offset == 0 {
			if s := tf.IndexTLSServerName(header[:size]); s != nil && s.Index > 5 && s.Index+1 < size {
				pos = s.Index + 1
			}
		}
		if c.records && offset == 0 && pos > 5 && pos < size {
			// Two TLSPlaintext records carry exactly the original handshake.
			// Preserve any subsequent records and report application byte counts.
			c.mark("TLS records")
			first := append([]byte(nil), b[:pos]...)
			second := make([]byte, 5+len(b)-pos)
			copy(second, b[:3])
			copy(second[5:], b[pos:])
			binary.BigEndian.PutUint16(first[3:], uint16(pos-5))
			binary.BigEndian.PutUint16(second[3:], uint16(size-pos))
			var n int
			var err error
			used := false
			if c.segment {
				n, err, used = firstSegment(c.Conn, first)
			}
			if !used {
				n, err = c.Conn.Write(first)
			} else {
				c.mark("first segment")
			}

			if err != nil {
				return n, err
			}
			if n != pos {
				return n, io.ErrShortWrite
			}
			time.Sleep(c.delay)
			m, err := c.Conn.Write(second)
			if m != len(second) && err == nil {
				err = io.ErrShortWrite
			}
			return n + max(0, m-5), err
		}
		if pos > offset {
			c.mark("TLS split")
			cuts = append(cuts, pos-offset)
		}
	}
	if offset == 0 && len(b) > 1 {
		cuts = append([]int{1}, cuts...)
	}
	n := 0
	for _, end := range append(cuts, len(b)) {
		wrote, err := c.Conn.Write(b[n:end])
		n += wrote
		if err != nil {
			return n, err
		}
		if n != end {
			return n, io.ErrShortWrite
		}
		if n < len(b) {
			time.Sleep(c.delay)
		}
	}
	return n, nil
}

// The second record header belongs to the wire representation only.
// Keep the next record and the TLS handshake bytes exactly as supplied.
func (c *firstRecord) writeIndependent(b []byte, size, recordAt, tcpAt int) (int, error) {
	wire := make([]byte, len(b)+5)
	copy(wire, b[:recordAt])
	binary.BigEndian.PutUint16(wire[3:5], uint16(recordAt-5))
	copy(wire[recordAt:], b[:3])
	binary.BigEndian.PutUint16(wire[recordAt+3:], uint16(size-recordAt))
	copy(wire[recordAt+5:], b[recordAt:])
	n := 0
	for _, end := range []int{tcpAt + 5, len(wire)} {
		m, e := c.Conn.Write(wire[n:end])
		n += m
		if e == nil && n != end {
			e = io.ErrShortWrite
		}
		if e != nil {
			return n - min(5, max(0, n-recordAt)), e
		}
		if n < len(wire) {
			time.Sleep(c.delay)
		}
	}
	return len(b), nil
}
