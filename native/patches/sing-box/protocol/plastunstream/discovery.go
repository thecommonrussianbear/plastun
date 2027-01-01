package plastunstream

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"os"

	"github.com/sagernet/sing-box/adapter"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// Register this sniffer explicitly in standalone mode only.
func DiscordDiscovery(_ context.Context, m *adapter.InboundContext, b []byte) error {
	if !discordRequest(b) {
		return os.ErrInvalid
	}
	m.Protocol = "plastun-discovery"
	return nil
}

func discordRequest(b []byte) bool {
	return len(b) == 74 && binary.BigEndian.Uint32(b) == 0x10046 && bytes.Equal(b[8:], emptyDiscovery[:])
}

func stunBinding(b []byte) bool {
	return len(b) >= 20 && len(b)%4 == 0 && binary.BigEndian.Uint16(b) == 1 &&
		int(binary.BigEndian.Uint16(b[2:])) == len(b)-20 && binary.BigEndian.Uint32(b[4:]) == 0x2112a442
}

var emptyDiscovery [66]byte
var discoveryProfiles = []struct {
	data  []byte
	count int
	local bool
}{
	{emptyDiscovery[:16], 2, false}, {emptyDiscovery[:16], 6, false}, {emptyDiscovery[:16], 12, false},
	{emptyDiscovery[:64], 2, false}, {emptyDiscovery[:64], 6, false},
	{quicProbe[:], 2, false}, {quicProbe[:], 6, false}, {emptyDiscovery[:64], 6, true},
	{nil, 0, false},
}

// D8 only applies on a socket that supports restoring its original hop limit.
func nearby(c net.Conn) func() error {
	udp, ok := c.(*net.UDPConn)
	if !ok {
		return nil
	}
	if udp.RemoteAddr().(*net.UDPAddr).IP.To4() != nil {
		p := ipv4.NewConn(udp)
		old, err := p.TTL()
		if err != nil || old < 1 || p.SetTTL(2) != nil {
			return nil
		}
		return func() error { return p.SetTTL(old) }
	}
	p := ipv6.NewConn(udp)
	old, err := p.HopLimit()
	if err != nil || old < 1 || p.SetHopLimit(2) != nil {
		return nil
	}
	return func() error { return p.SetHopLimit(old) }
}

func (c *quicSocket) discover() error {
	p := discoveryProfiles[c.token%uint64(len(discoveryProfiles))]
	var restore func() error
	if p.local {
		restore = nearby(c.Conn)
		if restore == nil {
			return nil
		}
	}
	for range p.count {
		if _, err := c.Conn.Write(p.data); err != nil {
			break
		}
	}
	if restore != nil {
		if err := restore(); err != nil {
			c.Conn.Close()
			return err
		}
	}
	return nil
}
