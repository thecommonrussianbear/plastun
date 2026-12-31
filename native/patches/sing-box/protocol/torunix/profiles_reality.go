package torunix

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

// A Reality handshake can end with EOF even on a reachable server.
// Retry only the outbound dial, before the caller can write application
// data. Never replay a request or start a new attempt after cancellation.
type realityDialer struct{ adapter.Outbound }

func (r realityDialer) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	start := time.Now()
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn, err := r.Outbound.DialContext(ctx, network, dst)
		if conn != nil || network != "tcp" || attempt >= 3 || time.Since(start) >= 5*time.Second ||
			(!errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF)) {
			return conn, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After((100 * time.Millisecond) << attempt):
		}
	}
}

// Several public links can point to the same server. Avoid simultaneous
// first probes there while allowing unrelated endpoints to progress.
type realityEndpoint struct {
	host string
	port int
}

func (c *candidate) realityEndpoint() realityEndpoint {
	if c.Protocol != "vless" {
		return realityEndpoint{}
	}
	tls, _ := c.options["tls"].(fields)
	if tls["reality"] == nil {
		return realityEndpoint{}
	}
	host, _ := c.options["server"].(string)
	port, _ := c.options["server_port"].(int)
	return realityEndpoint{host, port}
}
