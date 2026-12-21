// Package torunix is a Plastun addition to sing-box: an outbound that sends TCP
// streams to tor's SOCKS5 port listening on a unix-domain socket.
//
// Tor runs inside the app with "SocksPort unix:<path>", so there is no TCP proxy
// port on 127.0.0.1 for other apps on the device to find and use.
//
// The SOCKS5 username carries an isolation key: tor (IsolateSOCKSAuth, on by
// default) puts streams with different credentials on different circuits.
package torunix

import (
	"context"
	"net"
	"os"
	"strconv"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

const TypeTorUnix = "tor-unix"

type Options struct {
	LoopbackPort uint16 `json:"loopback_port,omitempty"`
	RouteFile    string `json:"route_file,omitempty"`
	// Path of tor's SOCKS unix socket.
	Path string `json:"path"`
	// Isolate streams by destination host (separate circuits per site).
	IsolateDestination bool `json:"isolate_destination,omitempty"`
}

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[Options](registry, TypeTorUnix, NewOutbound)
}

var _ adapter.Outbound = (*Outbound)(nil)

type Outbound struct {
	outbound.Adapter
	logger    logger.ContextLogger
	isolate   bool
	routeFile string
	dialer    unixDialer
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options Options) (adapter.Outbound, error) {
	if (options.Path == "") == (options.LoopbackPort == 0) {
		return nil, E.New("tor-unix: expected one local endpoint")
	}
	return &Outbound{
		Adapter:   outbound.NewAdapter(TypeTorUnix, tag, []string{N.NetworkTCP}, nil),
		logger:    logger,
		isolate:   options.IsolateDestination,
		routeFile: options.RouteFile,
		dialer:    unixDialer{path: options.Path, port: options.LoopbackPort},
	}, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) != N.NetworkTCP {
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound connection to ", destination)
	username, password := "plastun", "plastun"
	if h.routeFile != "" && !h.isolate {
		username, password = routeCredentials(h.routeFile)
	}
	if h.isolate {
		username = destination.AddrString()
	}
	// The server address is ignored by unixDialer; it only has to be valid.
	client := socks.NewClient(h.dialer, M.ParseSocksaddrHostPort("127.0.0.1", 9), socks.Version5, username, password)
	return client.DialContext(ctx, network, destination)
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

// Only an isolation group may be selected. Never read a destination from disk.
func routeCredentials(path string) (string, string) {
	data, err := os.ReadFile(path)
	if err == nil && len(data) == 1 && data[0] >= '0' && data[0] <= '2' {
		return "plastun-route-" + string(data), "update"
	}
	return "plastun-route-0", "update"
}

type unixDialer struct {
	port uint16
	path string
}

func (d unixDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	var dialer net.Dialer
	if d.port != 0 {
		return dialer.DialContext(ctx, "tcp", "127.0.0.1:"+strconv.Itoa(int(d.port)))
	}
	return dialer.DialContext(ctx, "unix", d.path)
}

func (d unixDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}
