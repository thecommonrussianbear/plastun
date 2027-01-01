package plastunstream

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Socket equivalents of Igareck Q4, Q5, Q3, followed by an unmodified
// attempt. A probe is independent of the user's datagram (no replay).
var quicRepeats = [...]int{1, 5, 20, 0}
var quicProbe = [620]byte{0x40}

func initialPacket(b []byte) bool {
	if len(b) < 1200 {
		return false
	}
	switch binary.BigEndian.Uint32(b[1:5]) {
	case 1:
		if b[0]&0xf0 != 0xc0 {
			return false
		}
	case 0x6b3343cf:
		if b[0]&0xf0 != 0xd0 {
			return false
		}
	default:
		return false
	}
	// Validate both connection IDs and the token and payload lengths.
	if b[5] < 8 || b[5] > 20 {
		return false
	}
	i := 6 + int(b[5])
	if b[i] > 20 {
		return false
	}
	i += 1 + int(b[i])
	for field := 0; field < 2; field++ {
		if i >= len(b) {
			return false
		}
		size := 1 << (b[i] >> 6)
		if size > len(b)-i {
			return false
		}
		value := uint64(b[i] & 63)
		for _, v := range b[i+1 : i+size] {
			value = value<<8 | uint64(v)
		}
		i += size
		if value > uint64(len(b)-i) {
			return false
		}
		if field == 1 {
			return value >= 17
		}
		i += int(value)
	}
	return false
}

type quicSocket struct {
	standalone bool
	discovery  atomic.Bool
	net.Conn
	state   *selection
	token   uint64
	mu      sync.Mutex
	started atomic.Bool
	settled atomic.Bool
	first   bool
}

func (t *transport) dialQUIC(ctx context.Context, d M.Socksaddr) (net.Conn, error) {
	c, err := t.direct.DialContext(ctx, N.NetworkUDP, d)
	if err != nil {
		return nil, err
	}
	family := "udp4"
	if addr, ok := c.RemoteAddr().(*net.UDPAddr); ok && addr.IP.To4() == nil {
		family = "udp6"
	}
	s := t.choice(d, t.cellular(), family)
	return &quicSocket{standalone: t.standalone, Conn: c, state: s, token: s.generation.Load()}, nil
}

func (c *quicSocket) finish(reply bool) {
	if !c.started.Load() || !c.settled.CompareAndSwap(false, true) {
		return
	}
	step := uint64(1)
	if reply {
		step = uint64(len(quicRepeats))
		if c.discovery.Load() {
			step = uint64(len(discoveryProfiles))
		}
	}
	c.state.generation.CompareAndSwap(c.token, c.token+step)
}

func (c *quicSocket) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.first {
		c.first = true
		if c.standalone && (stunBinding(b) || discordRequest(b)) {
			c.discovery.Store(true)
			c.started.Store(true)
			if err := c.discover(); err != nil {
				c.finish(false)
				return 0, err
			}
		} else if initialPacket(b) {
			c.started.Store(true)
			for range quicRepeats[c.token%uint64(len(quicRepeats))] {
				if _, err := c.Conn.Write(quicProbe[:]); err != nil {
					break
				}
			}
		}
	}
	n, err := c.Conn.Write(b)
	if err != nil {
		c.finish(false)
	}
	return n, err
}

func (c *quicSocket) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if c.discovery.Load() && n >= 20 && (binary.BigEndian.Uint32(b[4:]) == 0x2112a442 || (n == 74 && binary.BigEndian.Uint32(b) == 0x20046)) {
		c.finish(true)
	} else if n >= 7 && b[0]&0x80 != 0 && (binary.BigEndian.Uint32(b[1:5]) == 1 || binary.BigEndian.Uint32(b[1:5]) == 0x6b3343cf) {
		c.finish(true)
	} else if err != nil {
		c.finish(false)
	}
	return n, err
}

func (c *quicSocket) Close() error {
	c.finish(false)
	return c.Conn.Close()
}
