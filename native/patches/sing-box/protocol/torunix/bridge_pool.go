package torunix

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/vless"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const bridgePoolType = "plastun-bridge-pool"

type BridgePoolOptions struct {
	Path     string `json:"path"`
	Fallback string `json:"fallback"`
}

type bridgeFeed struct {
	Targets []string                      `json:"targets"`
	Servers []option.VLESSOutboundOptions `json:"servers"`
}

type bridgePool struct {
	outbound.Adapter
	context  context.Context
	router   adapter.Router
	logger   log.ContextLogger
	options  BridgePoolOptions
	fallback adapter.Outbound

	mu         sync.Mutex
	current    *poolServer
	previous   *poolServer
	trialUntil time.Time
	closed     bool
}

type poolServer struct {
	outbound adapter.Outbound
	scope    *adapter.Scope
	config   []byte
	users    int
	retired  bool
}

func RegisterBridgePool(registry *outbound.Registry) {
	outbound.Register[ProfileOptions](registry, "plastun-profiles", newProfiles)
	outbound.Register[BridgePoolOptions](registry, bridgePoolType, newBridgePool)
}

func newBridgePool(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options BridgePoolOptions) (adapter.Outbound, error) {
	if options.Path == "" || options.Fallback == "" || options.Fallback == tag {
		return nil, errors.New("bridge pool requires a feed path and fallback outbound")
	}
	return &bridgePool{
		Adapter: outbound.NewAdapter(bridgePoolType, tag, []string{N.NetworkTCP}, []string{options.Fallback}),
		context: ctx, router: router, logger: logger, options: options,
	}, nil
}

func (p *bridgePool) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStarted {
		return nil
	}
	fallback, ok := service.FromContext[adapter.OutboundManager](p.context).Outbound(p.options.Fallback)
	if !ok {
		return errors.New("bridge pool fallback not found")
	}
	p.mu.Lock()
	p.fallback = fallback
	p.mu.Unlock()
	ctx, cancel := context.WithCancel(scope.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.watch(ctx)
	}()
	scope.Add(func() error {
		cancel()
		<-done
		p.finishTrial(false)
		p.mu.Lock()
		p.closed = true
		p.mu.Unlock()
		p.selectServer(nil)
		return nil
	})
	return nil
}

func (p *bridgePool) watch(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	var last []byte
	var nextCheck time.Time
	rejection := p.rejection()
	for {
		now := time.Now()
		currentRejection := p.rejection()
		if !p.trialUntil.IsZero() && currentRejection != rejection {
			p.finishTrial(true)
			p.logger.Info("restored the previous VLESS route after a failed Tor health check")
		} else if !p.trialUntil.IsZero() && !now.Before(p.trialUntil) {
			p.finishTrial(false)
		}
		rejection = currentRejection
		data, err := readBridgeFeed(p.options.Path)
		if p.trialUntil.IsZero() && err == nil && (!bytes.Equal(last, data) || now.After(nextCheck)) {
			last = data
			nextCheck = now.Add(5 * time.Minute)
			p.refresh(ctx, data)
			if !p.trialUntil.IsZero() {
				rejection = p.rejection()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func readBridgeFeed(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	const maxSize = 256 * 1024
	data, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if len(data) > maxSize {
		return nil, errors.New("bridge feed is too large")
	}
	return data, err
}

func (p *bridgePool) refresh(ctx context.Context, data []byte) {
	var feed bridgeFeed
	if json.Unmarshal(data, &feed) != nil || len(feed.Servers) == 0 || len(feed.Servers) > 20 {
		return
	}
	targets := bridgeTargets(feed.Targets)
	if len(targets) == 0 {
		return
	}
	p.mu.Lock()
	current := p.current
	p.mu.Unlock()

	// Probe the active server against the same bridge endpoints and retain it
	// unless a candidate is meaningfully faster or the current one failed.
	var currentDelay uint16
	currentOK := false
	if current != nil {
		currentDelay, currentOK = bridgeDelay(ctx, targets, current.outbound)
	}
	var best *poolServer
	var bestDelay uint16
	queue := make(chan option.VLESSOutboundOptions, len(feed.Servers))
	type result struct {
		server *poolServer
		delay  uint16
	}
	results := make(chan result, len(feed.Servers))
	for _, server := range feed.Servers {
		queue <- server
	}
	close(queue)
	var workers sync.WaitGroup
	for range min(4, len(feed.Servers)) {
		workers.Go(func() {
			for options := range queue {
				if ctx.Err() != nil {
					return
				}
				config, err := json.Marshal(options)
				if err != nil || (current != nil && bytes.Equal(current.config, config)) {
					continue
				}
				candidate := p.makeServer(ctx, options, config)
				if candidate == nil {
					continue
				}
				if delay, ok := bridgeDelay(ctx, targets, candidate.outbound); ok {
					results <- result{candidate, delay}
				} else {
					candidate.scope.Close()
				}
			}
		})
	}
	workers.Wait()
	close(results)
	for sample := range results {
		if best == nil || sample.delay < bestDelay {
			if best != nil {
				best.scope.Close()
			}
			best, bestDelay = sample.server, sample.delay
		} else {
			sample.server.scope.Close()
		}
	}
	if ctx.Err() == nil && best != nil && (!currentOK || int(bestDelay)+100 < int(currentDelay)) {
		p.startTrial(best)
		p.logger.Info("trying a VLESS route verified against public WebTunnel hosts")
	} else if best != nil {
		best.scope.Close()
	}
	if ctx.Err() == nil && current != nil && !currentOK && best == nil {
		p.selectServer(nil)
	}
}

func (p *bridgePool) makeServer(ctx context.Context, options option.VLESSOutboundOptions, config []byte) *poolServer {
	candidate, err := vless.NewOutbound(p.context, p.router, p.logger, p.Tag(), options)
	if err != nil {
		return nil
	}
	scope := adapter.NewScope(ctx, p.logger)
	if err := scope.Start(p.Tag(), candidate.(adapter.Lifecycle), adapter.StartStateInitialize); err != nil {
		scope.Close()
		return nil
	}
	return &poolServer{outbound: candidate, scope: scope, config: config}
}

func bridgeTargets(values []string) []string {
	var targets []string
	seen := make(map[string]bool)
	for _, value := range values {
		parsed, err := url.Parse(value)
		if err != nil || parsed.Scheme != "https" || parsed.User != nil {
			continue
		}
		host := strings.ToLower(parsed.Hostname())
		host = strings.TrimSuffix(host, ".")
		if !strings.Contains(host, ".") || strings.Contains(host, ":") || net.ParseIP(host) != nil || strings.HasSuffix(host, ".onion") || seen[host] {
			continue
		}
		seen[host] = true
		targets = append(targets, (&url.URL{Scheme: "https", Host: parsed.Host, Path: "/"}).String())
		if len(targets) == 2 {
			break
		}
	}
	return targets
}

func bridgeDelay(ctx context.Context, targets []string, detour adapter.Outbound) (uint16, bool) {
	var total int
	for _, target := range targets {
		probe, cancel := context.WithTimeout(ctx, 8*time.Second)
		delay, err := urltest.URLTest(probe, target, detour)
		cancel()
		if err != nil {
			return 0, false
		}
		total += int(delay)
	}
	return uint16(total / len(targets)), true
}

func (p *bridgePool) rejection() string {
	data, err := readBridgeFeed(p.options.Path + ".reject")
	if err != nil {
		return ""
	}
	return string(data)
}

func (p *bridgePool) startTrial(server *poolServer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.previous = p.current
	p.current = server
	p.trialUntil = time.Now().Add(2 * time.Minute)
}

func (p *bridgePool) finishTrial(rollback bool) {
	p.mu.Lock()
	if p.trialUntil.IsZero() {
		p.mu.Unlock()
		return
	}
	retired := p.previous
	if rollback {
		retired = p.current
		p.current = p.previous
	}
	p.previous = nil
	p.trialUntil = time.Time{}
	closeRetired := false
	if retired != nil {
		retired.retired = true
		closeRetired = retired.users == 0
	}
	p.mu.Unlock()
	if closeRetired {
		retired.scope.Close()
	}
}

func (p *bridgePool) selectServer(server *poolServer) {
	p.mu.Lock()
	old := p.current
	p.current = server
	closeOld := false
	if old != nil {
		old.retired = true
		closeOld = old.users == 0
	}
	p.mu.Unlock()
	if closeOld {
		old.scope.Close()
	}
}

func (p *bridgePool) release(server *poolServer) {
	p.mu.Lock()
	server.users--
	closeServer := server.retired && server.users == 0
	p.mu.Unlock()
	if closeServer {
		server.scope.Close()
	}
}

func (p *bridgePool) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) != N.NetworkTCP {
		return nil, os.ErrInvalid
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, net.ErrClosed
	}
	server := p.current
	fallback := p.fallback
	if server != nil {
		server.users++
	}
	p.mu.Unlock()
	if server != nil {
		connection, err := server.outbound.DialContext(ctx, network, destination)
		if err == nil {
			return &poolConn{Conn: connection, release: func() { p.release(server) }}, nil
		}
		p.release(server)
	}
	if fallback == nil {
		return nil, net.ErrClosed
	}
	return fallback.DialContext(ctx, network, destination)
}

func (p *bridgePool) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

type poolConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *poolConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

func (c *poolConn) NeedHandshakeForRead() bool  { return N.NeedHandshakeForRead(c.Conn) }
func (c *poolConn) NeedHandshakeForWrite() bool { return N.NeedHandshakeForWrite(c.Conn) }
func (c *poolConn) Upstream() any               { return c.Conn }
