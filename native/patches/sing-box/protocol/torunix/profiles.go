package torunix

import (
	"archive/zip"
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type ProfileOptions struct {
	AssistTLS bool     `json:"assist_tls,omitempty"`
	Igareck   bool     `json:"igareck,omitempty"`
	GeoIP     string   `json:"geoip,omitempty"`
	GeoIP6    string   `json:"geoip6,omitempty"`
	Dir       string   `json:"dir"`
	Starter   string   `json:"starter,omitempty"`
	Mode      string   `json:"mode"`
	Country   string   `json:"country,omitempty"`
	Strategy  string   `json:"strategy,omitempty"`
	Links     []string `json:"links,omitempty"`
	Imported  []string `json:"imported,omitempty"`
	Rules     []string `json:"rules,omitempty"`
	Watch     bool     `json:"watch,omitempty"`
	Preview   bool     `json:"preview,omitempty"`
	Interval  int      `json:"interval,omitempty"`
}
type result struct {
	ServerFamily                      string `json:",omitempty"`
	Limited                           bool   `json:",omitempty"`
	Recovering                        bool   `json:",omitempty"`
	ID, Protocol, Country, IP, Source string
	SpeedKbps, Stability              int64
	MS, Score                         int64
}
type candidate struct {
	probeStarted                          time.Time
	probes                                *servicePool
	onlyEOF, retryHandshake, retryPartial bool
	limited, serviceFailure               [serviceCount]bool
	speedOK, speedFailed                  [serviceCount]byte
	services                              probeMarks
	details                               string
	uncertain, confirmed, slow, congested bool
	recheck                               bool
	parent                                *candidate
	problem                               string
	onVerified                            func(result)
	previousMS                            int64
	preferredFamily                       string
	previousAddr                          netip.Addr
	originalHost                          string
	qualityAt, bulkAt                     time.Time
	users                                 atomic.Int64
	retired                               atomic.Bool
	once                                  sync.Once
	result
	raw     string
	options fields
	private bool
	manual  bool
	origins []string
	live    adapter.Outbound
	scope   *adapter.Scope
}
type profiles struct {
	link        string
	detectLink  func() string
	linkChanged chan struct{}
	probes      servicePool
	excluded    map[string]bool
	torVerified atomic.Bool
	starters    []string
	firstRoute  chan struct{}
	checkNow    chan struct{}
	outbound.Adapter
	ctx         context.Context
	router      adapter.Router
	logger      log.ContextLogger
	cfg         ProfileOptions
	direct, tor adapter.Outbound
	mu          sync.RWMutex
	active      *candidate
	failures    atomic.Int32
	traffic     trafficWindow
	delivery    *deliveryClock
	broken      atomic.Bool
	cooldown    map[string]time.Time
	retained    map[string]string
	removed     map[string]bool
	secret      map[string]bool
	feedDates   sync.Map // built-in feed key to last successfully downloaded file commit
	cache       map[string][]string
	last        string
	exportReady bool
	previous    map[string]int64
}

var feeds = []string{
	"https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/verified.txt",
	"https://raw.githubusercontent.com/mrdevmohamed/v2ray-configs/main/All_Configs_Sub.txt",
	"https://raw.githubusercontent.com/slxkware/Vless-list/main/White%20Vless.txt",
	"https://raw.githubusercontent.com/coloramamoe/vless-parser/main/githubmirror/internet.txt",
	"https://raw.githubusercontent.com/hussaroff/lte-universal-checked/main/whitelist.txt",
	"https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",
	"https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS%2BAll_RUS.txt",
}

func newProfiles(ctx context.Context, r adapter.Router, l log.ContextLogger, tag string, c ProfileOptions) (adapter.Outbound, error) {
	if c.Dir == "" || c.Mode == "" {
		return nil, os.ErrInvalid
	}
	deps := []string{"direct"}
	if c.AssistTLS {
		deps = append(deps, "plastun-stream", "plastun-ss")
	}
	if c.Igareck {
		deps = append(deps, "igareck-tcp")
	}
	if !c.Preview && c.Mode == "mixed" {
		deps = append(deps, "tor")
	}
	return &profiles{linkChanged: make(chan struct{}, 1), firstRoute: make(chan struct{}), checkNow: make(chan struct{}, 1), Adapter: outbound.NewAdapter("plastun-profiles", tag, []string{N.NetworkTCP}, deps), ctx: ctx, router: r, logger: l, cfg: c}, nil
}
func (g *profiles) Start(stage adapter.StartStage, s *adapter.Scope) error {
	if stage != adapter.StartStateStarted {
		return nil
	}
	manager := service.FromContext[adapter.OutboundManager](g.ctx)
	g.direct, _ = manager.Outbound("direct")
	g.tor, _ = manager.Outbound("tor")
	if g.direct == nil {
		return os.ErrInvalid
	}
	if err := os.MkdirAll(g.cfg.Dir, 0700); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(s.Context())
	done := make(chan struct{})
	g.cleanLogs(time.Now())
	go func() { defer close(done); g.runRanking(ctx, g.probe, g.trace) }()
	cleaned := make(chan struct{})
	go func() {
		defer close(cleaned)
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				g.cleanLogs(now)
			}
		}
	}()
	s.Add(func() error { cancel(); <-done; <-cleaned; return nil })
	return nil
}

func (g *profiles) DialContext(ctx context.Context, network string, d M.Socksaddr) (net.Conn, error) {
	g.mu.RLock()
	if ready := g.firstRoute; ready != nil && g.active == nil {
		g.mu.RUnlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(8 * time.Second):
			return nil, errors.New("no verified route")
		case <-ready:
		}
		g.mu.RLock()
	}
	c, delivery := g.active, g.delivery
	if c != nil {
		c.users.Add(1)
	}
	g.mu.RUnlock()
	if c == nil {
		return nil, errors.New("no verified route")
	}
	conn, err := c.live.DialContext(ctx, network, d)
	// The old tunnel can fail while the scheduler is promoting a standby.
	// Retry only an unopened TCP stream, once, on a different verified VPN.
	if conn == nil && network == "tcp" && ctx.Err() == nil && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
		g.mu.RLock()
		next := g.active
		if next != nil && next != c && delivery != nil && delivery.vpnID != "" && g.delivery != nil && g.delivery.vpnID != "" && g.delivery.vpnID != delivery.vpnID {
			next.users.Add(1)
			delivery = g.delivery
		} else {
			next = nil
		}
		g.mu.RUnlock()
		if next != nil {
			c.release()
			c = next
			if ctx.Err() != nil {
				c.release()
				return nil, ctx.Err()
			}
			conn, err = c.live.DialContext(ctx, network, d)
		}
	}
	host := d.AddrString()
	if err != nil {
		if ctx.Err() == nil {
			g.observe(c, host, false)
		}
		c.release()
		return nil, err
	}
	observed := &observedConn{poolConn: &poolConn{Conn: conn, release: c.release}, delivery: delivery, report: func(ok bool) { g.observe(c, host, ok) }}
	return observed, nil
}
func (g *profiles) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}
func (g *profiles) path(name string) string { return filepath.Join(g.cfg.Dir, name) }
func atomicWrite(path string, write func(io.Writer) error) bool {
	f, err := os.CreateTemp(filepath.Dir(path), ".profile-*")
	if err != nil {
		return false
	}
	err = write(f)
	if f.Close() == nil && err == nil && os.Rename(f.Name(), path) == nil {
		return true
	}
	os.Remove(f.Name())
	return false
}
func saveData(path string, v any) bool {
	return atomicWrite(path, func(w io.Writer) error { return json.NewEncoder(w).Encode(v) })
}
func readData(path string, v any) {
	if f, e := os.Open(path); e == nil {
		defer f.Close()
		json.NewDecoder(io.LimitReader(f, 160<<20)).Decode(v)
	}
}

type httpsDial func(context.Context, string, string) (net.Conn, error)

func outboundDial(d adapter.Outbound) httpsDial {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		return d.DialContext(ctx, network, M.ParseSocksaddr(address))
	}
}

func readHTTPS(ctx context.Context, dial httpsDial, target string, limit int64, feed bool) (string, string) {
	return new(requestTimes).read(ctx, dial, target, limit, feed)
}
func (t *requestTimes) read(ctx context.Context, dial httpsDial, target string, limit int64, feed bool) (string, string) {
	t.start = time.Now()
	req, e := http.NewRequestWithContext(ctx, "GET", target, nil)
	if e != nil || req.URL.Scheme != "https" {
		return "", "некорректная конфигурация"
	}
	trace := t.outer()
	got := trace.GotConn
	trace.GotConn = func(info httptrace.GotConnInfo) { handshakeReady(ctx); got(info) }
	req = req.WithContext(httptrace.WithClientTrace(ctx, trace))
	// A nested WebSocket/HTTP transport can emit its own GotConn and
	// WroteRequest. Only observe socket events on the inner dial.
	dialCtx := httptrace.WithClientTrace(ctx, t.inner())
	// Each probe owns a single-use transport. net/http normally detaches
	// dial deadlines so other requests could reuse a pending connection.
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(dialCtx, "tcp", address)
		if err == nil {
			t.stamp(&t.dial)
			if !feed && conn != nil {
				proxyReady(ctx, time.Since(t.start))
				conn = &probeIOConn{Conn: conn, times: t}
			}
		}
		return conn, err
	}}
	defer tr.CloseIdleConnections()
	res, e := tr.RoundTrip(req)
	if e != nil {
		if feed && t.dial.Load() == 0 {
			return "", feedDialFailure(e)
		}
		return "", t.failure(e)
	}
	defer res.Body.Close()
	if !beginDownloadBody(ctx) {
		return "", "таймаут заголовков"
	}
	t.status = res.StatusCode
	if res.StatusCode != 200 {
		return "", "сервис проверки HTTP " + fmt.Sprint(res.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	t.size = len(b)
	if e != nil {
		return "", "чтение " + probeError(e)
	}
	if int64(len(b)) > limit {
		return "", "ответ превышает лимит"
	}
	return string(b), ""
}
func safeIP(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a) && !netip.MustParsePrefix("198.18.0.0/15").Contains(a)
}

// Pin only a public address. DNS can return the same set in a new order,
// so a retry must compare addresses, not simply use the second entry.
func probeAddress(ips []netip.Addr, previous netip.Addr) netip.Addr {
	return selectFamily(ips, previous, "")
}
func family(a netip.Addr) string {
	if a.Unmap().Is4() {
		return "IPv4"
	}
	if a.Is6() {
		return "IPv6"
	}
	return ""
}
func selectFamily(ips []netip.Addr, previous netip.Addr, preferred string) netip.Addr {
	var fallback, other netip.Addr
	previous = previous.Unmap()
	for _, ip := range ips {
		if ip.Zone() != "" || !safeIP(ip) {
			continue
		}
		ip = ip.Unmap()
		if ip == previous {
			fallback = ip
			continue
		}
		if previous.IsValid() && ip.Is4() != previous.Is4() || !previous.IsValid() && (preferred == "" || preferred == family(ip)) {
			return ip
		}
		if !other.IsValid() {
			other = ip
		}
	}
	if other.IsValid() {
		return other
	}
	return fallback
}

func (g *profiles) activate(ctx context.Context, c *candidate) bool {
	if c.Protocol != "tor" && !supportedVPN(c.Protocol) {
		return false
	}
	if c.live != nil {
		return true
	}
	c.configureWebSocket()
	p := c.options
	host, _ := p["server"].(string)
	if host == "" {
		c.details = " | конфигурация · отсутствует адрес сервера"
		return false
	}
	c.originalHost = host
	if !c.private || c.Source == "subscription" {
		a, e := netip.ParseAddr(host)
		if e != nil {
			at := time.Now()
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				c.uncertain = true
				c.details = fmt.Sprintf(" | DNS сервера · %s/%d мс", dnsReason(err), time.Since(at).Milliseconds())
				c.problem = "DNS"
				return false
			}
			a = selectFamily(ips, c.previousAddr, c.preferredFamily)
			c.details = fmt.Sprintf(" | DNS сервера · адресов %d/%d мс", len(ips), time.Since(at).Milliseconds())
		}
		if !safeIP(a) || a.Zone() != "" {
			c.details += " | фильтр адресов · нет допустимого публичного IP"
			return false
		}
		p["server"] = a.String()
		if e == nil {
			c.details += " | DNS сервера · указан IP"
		}
	} else if _, err := netip.ParseAddr(host); err == nil {
		c.details += " | DNS сервера · указан IP"
	} else {
		c.details += " | DNS сервера · разрешение имени при подключении"
	}
	if c.Protocol != "tor" {
		pinned, _ := p["server"].(string)
		addr, _ := netip.ParseAddr(pinned)
		c.ServerFamily = family(addr)
	}
	g.cfg.configureTransport(c)
	registry := service.FromContext[adapter.OutboundRegistry](g.ctx)
	opts, ok := registry.CreateOptions(c.Protocol)
	if !ok {
		c.details += " | конфигурация · протокол недоступен в этой сборке"
		return false
	}
	b, _ := json.Marshal(p)
	if json.Unmarshal(b, opts) != nil {
		c.details += " | конфигурация · неверные параметры протокола"
		return false
	}
	ob, err := registry.CreateOutbound(g.ctx, g.router, g.logger, "profile-"+c.ID, c.Protocol, opts)
	if err != nil {
		c.details += " | создание клиента · " + setupError(err)
		return false
	}
	s := adapter.NewScope(g.ctx, g.logger)
	if obj, ok := ob.(adapter.Lifecycle); ok {
		for _, stage := range adapter.ListStartStages {
			if err := s.Start(c.ID, obj, stage); err != nil {
				c.details += " | запуск протокола · " + setupError(err)
				s.Close()
				return false
			}
		}
	}
	if tls, ok := p["tls"].(fields); c.Protocol == "vless" && ok && tls["reality"] != nil && p["transport"] == nil {
		ob = realityDialer{ob}
	}
	c.live = ob
	c.scope = s
	return true
}
func (c *candidate) release() {
	if c.users.Add(-1) == 0 && c.retired.Load() {
		c.close()
	}
}

// The early route may outlive the worker. Retain immutable link metadata
// for recovery without sharing the worker's mutable probe state.
func (c *candidate) earlyRoute(r result) *candidate {
	return &candidate{result: r, live: c.live, parent: c, manual: c.manual, private: c.private, raw: c.raw, origins: slices.Clone(c.origins)}
}

func (c *candidate) close() {
	if c == nil {
		return
	}
	c.retired.Store(true)
	if c.users.Load() == 0 {
		c.once.Do(func() {
			if c.parent != nil {
				c.parent.release()
			}
			if c.scope != nil {
				c.scope.Close()
			}
		})
	}
}

func (g *profiles) trace(ctx context.Context, c *candidate) bool {
	c.probeStarted = time.Now()
	c.problem = ""
	c.details = ""
	c.services = probeMarks{}
	c.probes = &g.probes
	c.speedOK, c.speedFailed = [serviceCount]byte{}, [serviceCount]byte{}
	c.onlyEOF = false
	c.uncertain, c.confirmed, c.slow = false, false, false
	start := time.Now()
	if !g.activate(ctx, c) {
		if c.details == "" {
			c.details = " | конфигурация протокола"
		}
		if c.problem == "" {
			c.problem = "некорректная конфигурация"
		}
		return false
	}
	c.details += fmt.Sprintf(" | подготовка=OK/%d мс", time.Since(start).Milliseconds())
	if c.previousAddr.IsValid() {
		if addr, _ := c.options["server"].(string); addr != c.previousAddr.String() {
			c.details += " | другой IP из DNS"
		}
	}
	if c.Protocol != "tor" {
		return g.cfg.verifyVPN(ctx, c, c.request)
	}
	ip, loc, ms := g.cfg.verifyRoute(ctx, func(t context.Context, url string) string { body, _ := c.check(t, url, 8192); return body })
	if ms == 0 || ip == "" || loc == "" {
		c.problem = "нет подтверждения Tor"
		return false
	}
	// Record only the first validated HTTPS trace over the actual Tor outbound.
	// MIXED can already be carrying traffic through another protocol.
	c.problem = ""
	g.recordTorTrace(c, ip)
	c.IP = ip
	c.Country = loc
	c.MS = ms
	c.Score = ms
	return true
}

func (g *profiles) recordTorTrace(c *candidate, ip string) {
	if g.cfg.Mode == "mixed" && !g.cfg.Preview && c.ID == "tor" && c.Protocol == "tor" && ip != "" {
		if !g.torVerified.Load() && saveData(g.path("tor-verified.json"), true) {
			g.torVerified.Store(true)
		}
	}
}

func (g *profiles) probe(ctx context.Context, c *candidate) bool {
	parent := ctx
	timeout := 9 * time.Second
	if c.recheck {
		timeout = 12 * time.Second
	}
	// Allow two further full rounds after a slow first reply. The
	// verifier still stops early when neither origin can be reached.
	if g.cfg.extendedProbe(c) {
		timeout = 21 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if !g.trace(ctx, c) {
		c.details = " | лимит профиля=" + timeout.String() + c.details
		if ctx.Err() == context.DeadlineExceeded {
			c.details += " | истёк общий лимит проверки " + timeout.String()
		}
		return false
	}
	c.details = " | лимит профиля=" + timeout.String() + c.details
	if c.Protocol != "tor" {
		c.Limited = c.SpeedKbps == 0 && time.Since(c.bulkAt) > time.Minute
	}
	if c.onVerified != nil {
		c.onVerified(c.result)
	}
	g.cfg.enrichLocation(ctx, c, c.request)
	ms := c.MS
	if g.cfg.Strategy == "auto" || g.cfg.Strategy == "" {
		if past := c.previousMS; past > 0 {
			c.Score = (ms*3 + past) / 4
		}
	}
	interval := 5 * time.Minute
	if c.Protocol != "tor" && c.SpeedKbps == 0 {
		interval = time.Minute
	}
	if time.Since(c.qualityAt) >= interval {
		c.qualityAt = time.Now()
		if c.Protocol == "tor" {
			c.measureSpeed(ctx, g.cfg.Strategy == "eco", c.request)
		} else {
			quality, stop := context.WithTimeout(parent, 18*time.Second)
			c.details += " | отдельный лимит замера 18 с"
			c.measureSpeed(quality, g.cfg.Strategy == "eco", c.request)
			stop()
			c.Limited = c.SpeedKbps == 0 && time.Since(c.bulkAt) > time.Minute
		}
	} else {
		c.details += fmt.Sprintf(" | замер скорости отложен · предыдущий %d с назад", int(time.Since(c.qualityAt).Seconds()))
	}
	if c.SpeedKbps > 0 {
		penalty := 131072/c.SpeedKbps + 100 - c.Stability
		switch g.cfg.Strategy {
		case "speed":
			c.Score = (ms + 3*penalty) / 4
		case "", "auto":
			c.Score = (3*c.Score + penalty) / 4
		}
	} else if g.cfg.Strategy == "speed" {
		c.Score += 9000
	}
	for _, r := range g.cfg.Rules {
		if r == "favorite:"+c.ID {
			c.Score = c.Score * 4 / 5
		}
	}
	return true
}
func supportedVPN(kind string) bool {
	switch kind {
	case "vless", "hysteria2", "shadowsocks":
		return true
	}
	return false
}
func vpnLink(raw string) bool {
	scheme, _, ok := strings.Cut(raw, "://")
	return ok && (scheme == "vless" || scheme == "ss" || scheme == "hy2" || scheme == "hysteria2")
}
func (g *profiles) allowed(k string) bool {
	if !supportedVPN(k) {
		return false
	}
	switch g.cfg.Mode {
	case "auto", "mixed", "manual":
		return true
	}
	return g.cfg.Mode == k
}

type listResult struct {
	key   string
	lines []string
}

func publicFeedSource(link string) string {
	u, err := url.Parse(link)
	if err != nil {
		return ""
	}
	path := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if path[0] == "igareck" && len(path) == 4 {
		return path[0] + "/" + strings.TrimSuffix(path[3], ".txt")
	}
	return path[0]
}

func (g *profiles) sources() (sources []string, personal int) {
	if g.cfg.Mode == "manual" {
		return nil, 0
	}
	for _, s := range g.cfg.Links {
		if strings.HasPrefix(s, "sub+https://") {
			sources = append(sources, s[4:])
		}
	}
	personal = len(sources)
	if g.cfg.Strategy != "private" {
		sources = append(sources, feeds...)
	}
	return
}

// A one-shot connection uses exactly the same dispatcher as the long-running sweep.
func (g *profiles) connectFirst(ctx context.Context, parallel int, lists <-chan listResult, probe func(context.Context, *candidate) bool) {
	g.scan(ctx, probe, nil, lists, parallel)
}

// Keep the order within each feed but try the first server of each
// before consuming a long prefix of unreachable servers from one feed.
func interleaveSources(pool []*candidate) {
	next := make(map[string]int)
	depth := make(map[*candidate]int, len(pool))
	for _, c := range pool {
		depth[c] = next[c.Source] * 2
		if strings.HasPrefix(c.Source, "igareck/") || slices.ContainsFunc(c.origins, func(src string) bool { return strings.HasPrefix(src, "igareck/") }) {
			depth[c] = next[c.Source]
		} else if !c.private && c.Source != "starter" && c.Protocol != "tor" {
			depth[c]++
		}
		next[c.Source]++
	}
	sort.SliceStable(pool, func(i, j int) bool { return depth[pool[i]] < depth[pool[j]] })
}

// Shuffle only the unstarted public candidates. Keep personal entries in
// place before applying source/transport fairness and the verified ranking.
func shufflePublicVPN(pool []*candidate, shuffle func(int, func(int, int))) int {
	var indices []int
	for i, c := range pool {
		if !c.private && !c.manual && c.Protocol != "tor" && c.Source != "personal" && c.Source != "subscription" && c.Source != "import" {
			indices = append(indices, i)
		}
	}
	if len(indices) > 1 {
		shuffle(len(indices), func(i, j int) { a, b := indices[i], indices[j]; pool[a], pool[b] = pool[b], pool[a] })
	}
	return len(indices)
}

// Interleave feeds within each transport, then give every available
// transport one slot before the next cycle. Never rewrite credentials.
func diversifyVPN(pool []*candidate) {
	interleaveSources(pool)
	counts := map[string]int{}
	depth := make(map[*candidate]int, len(pool))
	for _, c := range pool {
		key := c.Protocol + "/" + c.transportLabel()
		depth[c] = counts[key]
		counts[key]++
	}
	sort.SliceStable(pool, func(i, j int) bool { return depth[pool[i]] < depth[pool[j]] })
}

func (g *profiles) load(ctx context.Context, refresh bool, arrived ...string) []*candidate {
	var stats *mergeStats
	var pool []*candidate
	seen := map[string]*candidate{}
	firstPersonal := true
	add := func(raw, src string, private bool) {
		raw = canonical(raw)
		if !vpnLink(raw) || len(raw) > 16384 {
			return
		}
		kind, p := parseServer(raw)
		if p == nil {
			return
		}
		if stats != nil {
			stats.parsed++
		}
		key := profileKey(kind, p)
		id := key[:16]
		// Preserve explicit personal selection, including its existing pin.
		if private {
			b, _ := json.Marshal(p)
			legacy := idOf(kind + string(b))
			id = legacy[:16]
			g.secret[legacy] = true
			g.secret[key] = true
			delete(g.retained, key[:16])
			delete(g.retained, id)
		}
		manual := src == "personal" && !g.removed[idOf(raw)] && firstPersonal && !slices.Contains(g.cfg.Rules, "block:"+id)
		if manual {
			firstPersonal = false
		}
		if (src == "personal" && g.removed[idOf(raw)]) || !g.allowed(kind) {
			if stats != nil {
				stats.filtered++
			}
			return
		}
		if prior := seen[key]; prior != nil {
			if kind == "vless" && !prior.private && !private && prior.Source != "import" {
				remembered := g.retained[prior.ID]
				if realityPreference(p, raw, remembered) > realityPreference(prior.options, prior.raw, remembered) {
					prior.raw, prior.options = raw, p
				}
			}
			if stats != nil {
				stats.duplicates++
			}
			if src != "cache" && src != prior.Source {
				for _, s := range prior.origins {
					if s == src {
						return
					}
				}
				prior.origins = append(prior.origins, src)
			}
			return
		}
		if slices.Contains(g.cfg.Rules, "block:"+id) {
			if stats != nil {
				stats.blocked++
			}
			return
		}
		if stats != nil {
			stats.protocols[kind]++
		}
		c := &candidate{result: result{ID: id, Protocol: kind, Source: src}, options: p, raw: raw, private: private, manual: manual}
		seen[key] = c
		pool = append(pool, c)
	}
	if g.cfg.Mode == "mixed" && g.tor != nil && !g.cfg.Preview && !slices.Contains(g.cfg.Rules, "block:tor") {
		pool = append(pool, &candidate{result: result{Protocol: "tor", ID: "tor", Source: "Tor"}, live: g.tor, private: true})
	}
	sources, personal := g.sources()
	for _, s := range g.cfg.Links {
		if strings.HasPrefix(s, "sub+https://") {
			continue
		}
		add(s, "personal", true)
	}
	if g.cfg.Mode == "manual" {
		g.exportReady = false
		return pool[:min(1, len(pool))]
	}
	g.exportReady = true
	if refresh {
		for item := range g.fetchLists(ctx, sources) {
			g.applyList(item)
			arrived = append(arrived, item.key)
		}
	}
	for i, s := range sources {
		key := idOf(s)
		if i >= personal {
			if date, ok := g.feedDates.Load(key); ok && !freshCommit(date.(time.Time), time.Now()) {
				delete(g.cache, key)
				continue
			}
		}
		if refresh && !slices.Contains(arrived, key) {
			if old := len(g.cache[key]); old > 0 {
				g.logUpdate(fmt.Sprintf("%s · используем сохранённый список · строк %d", listName(s, i), old))
			}
		}
		if i < personal && len(g.cache[key]) == 0 {
			g.exportReady = false
		}
		src := "subscription"
		if i >= personal {
			src = publicFeedSource(s)
		}
		before := len(pool)
		if slices.Contains(arrived, key) {
			stats = &mergeStats{protocols: map[string]int{}}
		}
		for _, line := range g.cache[key] {
			add(line, src, i < personal)
		}
		if stats != nil {
			g.logMerge(listName(s, i), *stats, len(g.cache[key]), len(pool)-before)
			stats = nil
		}
	}
	if g.cfg.Strategy != "private" {
		for _, line := range g.cfg.Imported {
			add(line, "import", false)
		}
		for _, line := range g.starters {
			add(line, "starter", false)
		}
		for _, line := range g.retained {
			add(line, "cache", false)
		}
	}
	return pool
}
func (g *profiles) archive() string {
	if len(g.cfg.Links) == 0 {
		return g.path("public-lists.zip")
	}
	return g.path("public-lists-" + idOf(strings.Join(g.cfg.Links, "\n"))[:32] + ".zip")
}
func (g *profiles) export() {
	var lines []string
	exported := map[string]bool{}
	size := 0
	for id, s := range g.retained {
		if g.excluded[id] {
			continue
		}
		if !vpnLink(canonical(s)) {
			continue
		}
		kind, p := parseServer(s)
		b, _ := json.Marshal(p)
		key := profileKey(kind, p)
		if p != nil && !exported[key] && !g.excluded[key[:16]] && !g.secret[idOf(kind+string(b))] && !g.secret[key] {
			exported[key] = true
			size += len(s) + 1
			lines = append(lines, s)
		}
	}
	if len(lines) == 0 || size > 64<<20 {
		os.Remove(g.archive())
		return
	}
	sort.Strings(lines)
	atomicWrite(g.archive(), func(w io.Writer) error {
		z := zip.NewWriter(w)
		f, e := z.Create("all.txt")
		if e != nil {
			return e
		}
		buf := bufio.NewWriter(f)
		for _, line := range lines {
			if _, e = buf.WriteString(line + "\n"); e != nil {
				return e
			}
		}
		if e = buf.Flush(); e != nil {
			return e
		}
		return z.Close()
	})
}
func (g *profiles) logVPN(line string) {
	if g.logger != nil {
		g.logger.Info(line)
	}
	g.appendLog("switches.log", line)
}

func (g *profiles) selectRoute(c *candidate, cause ...string) {
	g.mu.Lock()
	old := g.active
	traffic := g.traffic
	if old != c {
		g.active = c
	}
	if old != nil && c == nil && g.firstRoute == nil {
		// Bound new dials during recovery just like the initial connection.
		g.firstRoute = make(chan struct{})
	}
	if c != nil && g.firstRoute != nil {
		close(g.firstRoute)
		g.firstRoute = nil
	}
	if old != c {
		g.traffic = trafficWindow{}
		g.delivery = nil
		if c != nil {
			g.delivery = &deliveryClock{start: time.Now()}
			if c.Protocol != "tor" {
				g.delivery.vpnID = c.ID
			}
		}
		g.broken.Store(false)
		g.failures.Store(0)
	}
	g.mu.Unlock()
	if old != c && (c != nil || len(cause) > 0) {
		reason := "первое подключение"
		if len(cause) > 0 {
			reason = cause[0]
		}
		if strings.HasPrefix(reason, "массовые обрывы трафика") {
			reason += fmt.Sprintf(" · обрывов %d · с данными %d · окно до 10 с", traffic.failed, traffic.received)
		}
		describe := func(x *candidate) string {
			if x == nil {
				return "нет маршрута"
			}
			speed := "скорость не измерена"
			if x.SpeedKbps > 0 {
				speed = fmt.Sprintf("%d кбит/с", x.SpeedKbps)
			}
			return fmt.Sprintf("%s %s %s %d мс · ID %s", x.Protocol, x.Country, speed, x.MS, x.logID())
		}
		line := fmt.Sprintf("%s VPN %s: %s → %s", time.Now().Format(time.RFC3339), reason, describe(old), describe(c))
		g.logVPN(line)
	}
	var info result
	if c != nil {
		info = c.result
		if c.Protocol != "tor" && g.useful(c) {
			info.Limited = false
		}
	} else if old != nil && len(cause) > 0 {
		info.Recovering = true
	}
	data, _ := json.Marshal(info)
	if string(data) != g.last && saveData(g.path("route.json"), info) {
		g.last = string(data)
	}
}

// Compare only fully measured throughput. Retain an explicit latency/eco strategy.
func (g *profiles) faster(a, b *candidate) bool {
	if (g.cfg.Strategy == "" || g.cfg.Strategy == "auto" || g.cfg.Strategy == "speed" || g.cfg.Strategy == "private") && a.SpeedKbps != b.SpeedKbps {
		return a.SpeedKbps > b.SpeedKbps
	}
	if g.cfg.Strategy != "latency" && g.cfg.Strategy != "eco" && a.SpeedKbps > 0 && a.SpeedKbps == b.SpeedKbps && a.MS != b.MS {
		return a.MS < b.MS
	}
	return a.Score < b.Score
}

// Distinct profile IDs can share one failing server, even across ports.
// Public candidates are pinned to a resolved IP before verification.
func serverIP(c *candidate) netip.Addr {
	if c.parent != nil {
		c = c.parent
	}
	host, _ := c.options["server"].(string)
	ip, _ := netip.ParseAddr(host)
	return ip.Unmap()
}

func (g *profiles) verifiedBackup(old *candidate, top []*candidate) *candidate {
	var best, other *candidate
	failed := serverIP(old)
	better := func(c, b *candidate) bool {
		return b == nil || c.SpeedKbps > b.SpeedKbps || c.SpeedKbps == b.SpeedKbps && c.MS < b.MS
	}
	for _, c := range top {
		if c == old || !g.eligible(c) {
			continue
		}
		if better(c, best) {
			best = c
		}
		if g.cfg.Mode == "auto" && failed.IsValid() && c.Protocol != "tor" {
			if addr := serverIP(c); addr.IsValid() && addr != failed && better(c, other) {
				other = c
			}
		}
	}
	if other != nil && best != nil && best.Protocol != "tor" && serverIP(best) == failed {
		return other
	}
	return best
}

func (g *profiles) shouldSwitch(next, current *candidate) bool {
	if current.Limited && current.Protocol != "tor" && next.Protocol != "tor" && current != next && !g.useful(current) && (current.SpeedKbps <= 0 || next.SpeedKbps <= 0) {
		return next.SpeedKbps > 0 || latencyGain(next, current)
	}
	if next == current || !g.faster(next, current) {
		return false
	}
	if g.cfg.Strategy != "latency" && g.cfg.Strategy != "eco" && next.Protocol != "tor" && current.Protocol != "tor" {
		if next.SpeedKbps <= 0 || current.SpeedKbps <= 0 {
			return false
		}
		return next.SpeedKbps*10 >= current.SpeedKbps*11
	}
	return next.Score*10 <= current.Score*9
}

// A sweep builds a new map. Include the serving route even if its
// independent retest has not finished. Do not modify the sweep itself.
func (g *profiles) publishCountries(rows map[string]map[string]int64) {
	if c := g.active; c != nil && c.Country != "" && c.MS > 0 {
		view := make(map[string]map[string]int64, len(rows)+1)
		for code, row := range rows {
			view[code] = row
		}
		active := make(map[string]int64)
		for k, v := range rows[c.Country] {
			active[k] = v
		}
		view[c.Country] = active
		recordCountry(view, c)
		rows = view
	}
	saveData(g.path("countries.json"), rows)
}

func recordCountry(countries map[string]map[string]int64, c *candidate) bool {
	changed := false
	if c.Country == "" || c.MS <= 0 {
		return false
	}
	m := countries[c.Country]
	if m == nil {
		m = map[string]int64{}
		countries[c.Country] = m
	}
	put := func(key string) {
		speed := "_speed:" + key
		if m[key] == 0 || c.SpeedKbps > m[speed] || c.SpeedKbps == m[speed] && c.MS < m[key] {
			changed = true
			m[key] = c.MS
			if c.SpeedKbps > 0 {
				m[speed] = c.SpeedKbps
			}
		}
	}
	put(c.Protocol)
	if c.manual {
		put("_manual:" + c.Protocol)
	}
	return changed
}

func (g *profiles) eligible(c *candidate) bool {
	if c.Protocol != "tor" && !supportedVPN(c.Protocol) {
		return false
	}
	if until, ok := g.cooldown[c.ID]; ok && time.Now().Before(until) {
		return false
	}
	if g.cfg.Country != "" && !strings.EqualFold(c.Country, g.cfg.Country) {
		return false
	}
	return g.permitted(c.ID)
}
func (g *profiles) permitted(id string) bool {
	for _, r := range g.cfg.Rules {
		if strings.HasPrefix(r, "pin:") && r != "pin:"+id || r == "block:"+id {
			return false
		}
	}
	return true
}

// The desktop UI atomically publishes the merged list after committing settings.
// Claim it before reading so an overlapping import remains queued.
func (g *profiles) takeImports() bool {
	if g.cfg.Preview || g.cfg.Mode == "manual" || g.cfg.Strategy == "private" {
		return false
	}
	path := g.path("import-next.json")
	if _, err := os.Stat(path); err != nil {
		return false
	}
	claimed := path + ".reading"
	if os.Rename(path, claimed) != nil {
		return false
	}
	defer os.Remove(claimed)
	f, err := os.Open(claimed)
	if err != nil {
		return false
	}
	defer f.Close()
	var links []string
	if json.NewDecoder(io.LimitReader(f, 160<<20)).Decode(&links) != nil || len(links) == 0 {
		return false
	}
	// The notification can predate this process. Never roll back a newer config.
	seen := make(map[string]bool, len(g.cfg.Imported))
	for _, link := range g.cfg.Imported {
		seen[link] = true
	}
	before := len(g.cfg.Imported)
	for _, link := range links {
		if !seen[link] {
			g.cfg.Imported = append(g.cfg.Imported, link)
			seen[link] = true
		}
	}
	added := len(g.cfg.Imported) - before
	g.logUpdate(fmt.Sprintf("Импорт VPN · записей %d · новых %d · дубликатов %d", len(links), added, len(links)-added))
	return true
}

// Merge only the new measurements into the already published ranking.
// The old prefix wins ties, so equally good routes do not jump in the UI.
func mergeReports(rows []result, prefix int) {
	if prefix == len(rows) {
		return
	}
	added := append([]result(nil), rows[prefix:]...)
	sort.SliceStable(added, func(i, j int) bool { return added[i].Score < added[j].Score })
	i, j := prefix-1, len(added)-1
	for pos := len(rows) - 1; j >= 0; pos-- {
		if i >= 0 && rows[i].Score > added[j].Score {
			rows[pos] = rows[i]
			i--
		} else {
			rows[pos] = added[j]
			j--
		}
	}
}
func reportInterval(n int) time.Duration {
	return time.Duration(1+min(9, n/500)) * time.Second
}

// A cold start without network must not postpone discovery for a full interval.
func (g *profiles) refreshDelay() time.Duration {
	minutes := g.cfg.Interval
	if minutes < 5 {
		minutes = 60
	}
	if g.cfg.Mode != "manual" && len(g.cache) == 0 && (g.cfg.Strategy != "private" || !g.exportReady) {
		if g.cfg.Strategy == "eco" {
			return 3 * time.Minute
		}
		return time.Minute
	}
	return time.Duration(minutes) * time.Minute
}

func (g *profiles) rank(ctx context.Context, measure func(context.Context, *candidate) bool) {
	g.runRanking(ctx, measure, nil)
}
func (g *profiles) readStarter() {
	if g.cfg.Starter == "" || g.cfg.Strategy == "private" || g.cfg.Mode == "manual" || !g.allowed("vless") {
		return
	}
	f, err := os.Open(g.cfg.Starter)
	if err != nil {
		return
	}
	defer f.Close()
	scan := bufio.NewScanner(io.LimitReader(f, 4<<20))
	for scan.Scan() {
		if line := strings.TrimSpace(scan.Text()); strings.HasPrefix(line, "vless://") {
			g.starters = append(g.starters, line)
		}
	}
}
func (g *profiles) runRanking(ctx context.Context, measure, trace func(context.Context, *candidate) bool) {
	if (g.ctx == nil && g.detectLink == nil) || g.cfg.Mode == "tor" || g.cfg.Mode == "mixed" {
		g.scan(ctx, measure, trace, nil, 0)
		return
	}
	g.networkRanking(ctx, measure, trace)
}
func (g *profiles) scan(ctx context.Context, measure, trace func(context.Context, *candidate) bool, lists <-chan listResult, firstOnly int) {
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() { cancel(); workers.Wait() }()

	g.previous = nil
	g.excluded = nil
	g.starters = nil
	proven := map[string]bool{}
	readData(g.rankFile("proven.json"), &proven)
	if proven == nil {
		proven = map[string]bool{}
	}
	protected := g.otherScores()
	readData(g.rankFile("scores.json"), &g.previous)
	if g.previous == nil {
		g.previous = map[string]int64{}
	}
	readData(g.path("verified.json"), &g.retained)
	if g.retained == nil {
		g.retained = map[string]string{}
	}
	readData(g.path("private-ids.json"), &g.secret)
	if g.secret == nil {
		g.secret = map[string]bool{}
	}
	if g.cache == nil {
		g.cache = map[string][]string{}
	}
	preview := g.cfg.Preview
	if !preview {
		os.Remove(g.path("next"))
		g.torVerified.Store(false)
		os.Remove(g.path("tor-verified.json"))
		os.Remove(g.archive())
		g.selectRoute(nil)
	}
	var top []*candidate
	defer func() {
		if !preview && firstOnly == 0 {
			g.selectRoute(nil)
		}
		for _, c := range top {
			if firstOnly > 0 && g.active == c {
				continue
			}
			c.close()
		}
	}()
	var refreshAt, checkAt, healthAt, torAt time.Time
	load := func(refresh bool, arrived ...string) []*candidate {
		pool := g.load(ctx, refresh, arrived...)
		if refresh {
			refreshAt = time.Now().Add(g.refreshDelay())
			if sources, _ := g.sources(); len(sources) > 0 && ctx.Err() == nil {
				g.logUpdate(fmt.Sprintf("Списки VPN · после объединения %d · следующее обновление в %s", len(pool), refreshAt.Format("15:04:05")))
			}
		}
		if ctx.Err() == nil && !g.exportReady {
			os.Remove(g.archive())
		}
		return pool
	}
	var avoid string
	g.removed = map[string]bool{}
	readData(g.path("removed-personal.json"), &g.removed)
	if g.removed == nil {
		g.removed = map[string]bool{}
	}
	personalMisses := map[string]int{}
	readData(g.rankFile("personal-misses.json"), &personalMisses)
	if personalMisses == nil {
		personalMisses = map[string]int{}
	}
	misses := map[string]int{}
	var savedMisses map[string]int
	readData(g.rankFile("misses.json"), &savedMisses)
	for id, count := range savedMisses {
		if count == 1 && g.retained[id] != "" {
			misses[id] = 1
		}
	}
	parallel := 4
	period := 20 * time.Second
	interval := 2 * time.Minute
	if preview {
		parallel = 2
		interval = 4 * time.Minute
	}
	if g.cfg.Strategy == "eco" {
		parallel = 2
		if preview {
			parallel = 1
		}
		period = 120 * time.Second
		interval = 10 * time.Minute
	}
	g.cooldown = map[string]time.Time{}
	readData(g.rankFile("excluded.json"), &g.excluded)
	if g.excluded == nil {
		g.excluded = map[string]bool{}
	}
	g.readStarter()
	// Stream fresh downloads and any one-hop public lists through the same
	// addFeed path, preserving local candidates and the current policy.
	var previewStarted time.Time
	if lists == nil && firstOnly == 0 && trace != nil && (!preview || g.cfg.Watch) {
		lists, previewStarted = g.startupLists(ctx)
	}
	if lists != nil || firstOnly > 0 {
		refreshAt = time.Now().Add(g.refreshDelay())
	}
	recovering := false
	choose := func() {
		sort.SliceStable(top, func(i, j int) bool { return g.faster(top[i], top[j]) })
		for _, c := range top {
			if c.ID == avoid && len(top) > 1 {
				continue
			}
			if !g.eligible(c) {
				continue
			}
			if g.active == nil || g.active.ID == avoid || g.shouldSwitch(c, g.active) {
				healthAt = time.Now().Add(period)
				reason := "первое подключение"
				if recovering {
					reason = "восстановление"
				} else if g.active != nil {
					reason = "лучше по рейтингу"
					if g.active.ID == avoid {
						reason = "по запросу"
					}
				}
				g.selectRoute(c, reason)
				recovering = false
			}
			break
		}
		for len(top) > 6 {
			i := len(top) - 1
			if top[i] == g.active {
				i--
			}
			top[i].close()
			top = append(top[:i], top[i+1:]...)
		}
	}
	var forget func(*candidate)
	retryImmediately := false
	recoveryDelay := time.Duration(0)
	health := func() {
		if preview {
			return
		}
		if os.Remove(g.path("next")) == nil {
			if g.active != nil {
				avoid = g.active.ID
			}
			choose()
			if len(top) < 2 {
				checkAt = time.Time{}
			}
		}
		if c := g.active; c != nil && c.publicCandidate() && !proven[c.ID] && g.delivery.proven(c.ID) && c.raw != "" {
			proven[c.ID] = true
			g.retained[c.ID] = c.raw
			saveData(g.path("verified.json"), g.retained)
			saveData(g.rankFile("proven.json"), proven)
		}
		burst := g.broken.Load()
		if g.active == nil || !burst && time.Now().Before(healthAt) && g.failures.Load() < 3 {
			return
		}
		healthAt = time.Now().Add(period)
		old := g.active
		previous := old.result
		at := time.Now()
		// A few failed streams can race successful traffic on startup.
		// Keep the only working VPN available during one bounded recheck.
		// An eligible standby still takes priority immediately.
		rechecking := burst && old.Protocol != "tor" && !slices.ContainsFunc(top, func(c *candidate) bool {
			return c != old && g.eligible(c)
		}) && g.beginBurstRecheck(old)
		var ok bool
		if rechecking && trace != nil {
			// Don't block recovery on the optional speed test.
			t, cancel := context.WithTimeout(ctx, 12*time.Second)
			ok = trace(t, old) && t.Err() == nil
			cancel()
		} else {
			ok = (!burst || rechecking) && measure(ctx, old)
		}
		if rechecking {
			// Require fresh verification. Another burst during the check wins.
			burst = !ok || g.broken.Load()
			if !burst {
				old.details += " | единственный маршрут подтверждён после обрывов трафика"
			}
		}
		// A failed IP lookup alone does not mean the tunnel stopped working.
		if !burst && !ok && !old.confirmed && !old.uncertain && trace != nil && g.cfg.Country == "" && ctx.Err() == nil {
			g.logCheck(old, 0, 0, 0, time.Since(at), false, false)
			score := old.Score
			at = time.Now()
			t, cancel := context.WithTimeout(ctx, 9*time.Second)
			ok = trace(t, old)
			cancel()
			old.Score = score
		}
		if ctx.Err() != nil {
			return
		}
		if !burst {
			if ok && old.Protocol != "tor" {
				keepVerifiedLocation(previous, &old.result)
			}
			// Only a previously admitted VPN can stay online without a fresh
			// quorum. A failed control service alone is not a broken tunnel.
			if !ok && g.keepDuringOutage(old) {
				old.Limited = !g.useful(old)
				g.selectRoute(old)
				if old.Limited {
					old.details += " | ограниченное соединение · проверяем резерв"
				}
				g.logCheck(old, 0, 0, 0, time.Since(at), false, false)
				g.rescue(ctx, old, top, trace)
				return
			}
			g.logCheck(old, 0, 0, 0, time.Since(at), ok, false)
		}
		burst = burst || g.broken.Load()
		if burst || !ok || !g.eligible(old) {
			// A failed route has no performance threshold. Publish the best
			// surviving verified route before any disk cleanup or new probes.
			avoid = ""
			top = slices.DeleteFunc(top, func(c *candidate) bool { return c == old })
			backup := g.verifiedBackup(old, top)
			reason := "маршрут недоступен"
			if burst {
				reason = "массовые обрывы трафика"
				g.cooldown[old.ID] = time.Now().Add(45 * time.Second)
			} else if backup != nil {
				g.cooldown[old.ID] = time.Now().Add(15 * time.Second)
			}
			if !burst && old.problem != "" {
				reason += " · " + old.problem
			}
			if until := g.cooldown[old.ID]; until.After(time.Now()) {
				reason += " · пауза до " + until.Format("15:04:05.000")
			}
			if backup == nil {
				reason += " · нет проверенного резерва"
			}
			g.selectRoute(backup, reason)
			old.close()
			delete(g.previous, old.ID)
			if forget != nil && (!old.uncertain || burst) {
				forget(old)
			}
			if backup == nil {
				recovering = true
				checkAt = time.Time{}
				retryImmediately = true
				recoveryDelay = 2 * time.Second
			}
			return
		} else {
			g.failures.Store(0)
			g.selectRoute(old)
			if old.Limited && !g.useful(old) {
				g.rescue(ctx, old, top, trace)
				return
			}
		}
		choose()
	}
	var pass int
	var prior struct{ Servers []result }
	readData(g.rankFile("routes.json"), &prior)
	// Country history is never used as a dial target or a live standby.
	type observation struct {
		Row    result
		Missed bool
	}
	history := map[string]observation{}
	readData(g.rankFile("country-history.json"), &history)
	if history == nil {
		history = map[string]observation{}
	}
	remember := func(r result) {
		if r.Country != "" && r.MS > 0 && r.Protocol != "tor" {
			r.IP = ""
			r.Source = ""
			history[r.ID] = observation{Row: r}
		}
	}
	for _, r := range prior.Servers {
		if r.Protocol != "tor" && !supportedVPN(r.Protocol) {
			continue
		}
		if _, ok := history[r.ID]; !ok {
			remember(r)
		}
	}
	if g.active != nil {
		remember(g.active.result)
	}
	for ctx.Err() == nil {
		now := time.Now()
		if lists == nil && os.Remove(g.path("refresh")) == nil {
			g.logUpdate("Списки VPN · запрошено внеплановое обновление")
			refreshAt = time.Time{}
		}
		if g.takeImports() {
			checkAt = time.Time{}
		}
		if now.Before(checkAt) && now.Before(refreshAt) {
			select {
			case <-ctx.Done():
				return
			case <-g.checkNow:
				health()
			case <-time.After(time.Second):
				health()
			}
			continue
		}
		retryImmediately = false
		startedPass := time.Now()
		pool := load(!now.Before(refreshAt))
		if firstOnly > 0 {
			pool = slices.DeleteFunc(pool, func(c *candidate) bool { return !g.permitted(c.ID) })
		}
		if ctx.Err() != nil {
			return
		}
		old := g.active
		// Keep verified standbys live during the next pass. Replace or
		// retire each one only when its own fresh result arrives.
		top = slices.DeleteFunc(top, func(c *candidate) bool {
			if c == old || slices.ContainsFunc(pool, func(n *candidate) bool { return n.ID == c.ID }) {
				return false
			}
			c.close()
			return true
		})
		order := g.preferredOrder(prior.Servers)
		score := func(c *candidate) int64 {
			if old != nil && old.ID == c.ID {
				return -2
			}
			if c.Protocol == "tor" {
				return -1
			}
			if pos := order[c.ID]; pos > 0 {
				return pos
			}
			if s := g.previous[c.ID]; s > 0 {
				return int64(len(order)) + s
			}
			if g.retained[c.ID] != "" {
				return 1 << 59
			}
			return 1 << 60
		}
		arrange := func(remaining []*candidate) {
			if n := shufflePublicVPN(remaining, rand.Shuffle); n > 1 {
				g.logUpdate(fmt.Sprintf("VPN · перемешаны публичные профили перед проверкой · %d", n))
			}
			diversifyVPN(remaining)
			sort.SliceStable(remaining, func(i, j int) bool { return score(remaining[i]) < score(remaining[j]) })
		}
		arrange(pool)
		rows := []result{}
		pass++
		if len(pool) > 0 {
			g.logUpdate(fmt.Sprintf("VPN · обход %d · в очереди на старте %d · адресов из комплекта %d · сохранено ранее %d · подробности в разделе «Проверки VPN»", pass, len(pool), len(g.starters), len(g.retained)))
		}
		// Cached measurements are display-only. Never dial an unverified cached row.
		pending := map[string]result{}
		cachedRows := map[string]result{}
		candidates := map[string]*candidate{}
		for _, c := range pool {
			candidates[c.ID] = c
		}
		for _, r := range prior.Servers {
			if r.Protocol != "tor" && !supportedVPN(r.Protocol) {
				continue
			}
			if g.previous[r.ID] > 0 && !g.excluded[r.ID] {
				if candidates[r.ID] != nil {
					pending[r.ID] = r
				} else {
					cachedRows[r.ID] = r
				}
			}
		}
		// A successful feed download and admission to the queue are distinct.
		publicLoaded, publicQueued := 0, 0
		countPublic := func() {
			publicLoaded, publicQueued = 0, 0
			for _, link := range feeds {
				if len(g.cache[idOf(link)]) > 0 {
					publicLoaded++
				}
			}
			for _, c := range pool {
				switch c.Source {
				case "personal", "import", "cache", "starter", "subscription", "Tor", "":
				default:
					publicQueued++
				}
			}
		}
		countPublic()
		var retries recheckQueue
		recoveries := make(map[string]int)
		retrying, retried, recovered, sinceRetry := 0, 0, 0, 0
		rechecksDone := func() bool { return len(retries) == 0 && retrying == 0 }
		passed, unknown, unstable := 0, 0, 0
		found := map[string]int{}
		completed := 0
		var issues probeIssues
		var services serviceStats
		problems := map[string]int{}
		lastLog := time.Time{}
		nextSummary := time.Now().Add(time.Minute)
		counters := func(n int) fields {
			return fields{"Preview": preview, "PublicLoaded": publicLoaded, "PublicQueued": publicQueued, "Loading": lists != nil, "Pass": pass, "Checked": n, "Total": len(pool), "Working": passed, "Unstable": unstable, "RecheckQueued": len(retries), "RecheckRunning": retrying, "RecheckUnresolved": max(0, unstable-len(retries)-retrying), "Failed": max(0, n-passed-unstable), "Countries": len(found), "Unknown": unknown, "At": time.Now().Unix()}
		}
		progress := func(n int) {
			saveData(g.path("progress.json"), counters(n))
			if (n < len(pool) || !rechecksDone()) && !time.Now().Before(nextSummary) {
				g.logUpdate(fmt.Sprintf("VPN · обход %d · проверено %d/%d · работают %d · Перепроверка %d · повторно проверено %d, из них заработали %d", pass, n, len(pool), passed, unstable, retried, recovered))
				g.logUpdate(fmt.Sprintf("VPN · обход %d · в очереди повтора %d · повторяются сейчас %d · без результата после повтора %d", pass, len(retries), retrying, max(0, unstable-len(retries)-retrying)))
				g.logIssues(pass, issues)
				g.logServices(pass, services)
				nextSummary = time.Now().Add(5 * time.Minute)
			}
			if len(problems) > 0 && (n == len(pool) && rechecksDone() || time.Since(lastLog) >= 30*time.Second) {
				var causes []string
				for why, count := range problems {
					causes = append(causes, fmt.Sprintf("%s — %d", why, count))
				}
				sort.Strings(causes)
				g.logVPN(fmt.Sprintf("%s VPN обход %d, %d/%d · работают %d · Перепроверка %d · ошибок %d · %s", time.Now().Format(time.RFC3339), pass, n, len(pool), passed, unstable, max(0, n-passed-unstable), strings.Join(causes, " · ")))
				lastLog = time.Now()
				clear(problems)
			}
		}
		progress(0)
		counts := map[string]int{}
		var persist time.Time
		var failed []string
		personalFailed := map[string]string{}
		confirmedFailures := map[string]bool{}
		vpnOK := false
		publicOK := false
		var published, progressAt time.Time
		sortedRows, reported := 0, -1
		countries := map[string]map[string]int64{}
		rejected := map[string]bool{}
		// Use a last known measurement only while there is no healthy alternative.
		var countryUpdate time.Time
		showCountries := func() {
			countryUpdate = time.Now()
			fallback := map[string]map[string]int64{}
			for id, h := range history {
				if !g.excluded[id] && countries[h.Row.Country] == nil && candidates[id] != nil {
					recordCountry(fallback, &candidate{result: h.Row, manual: candidates[id].manual})
				}
			}
			for code, row := range countries {
				fallback[code] = row
			}
			g.publishCountries(fallback)
		}
		announce := func(c *candidate) {
			newProtocol := countries[c.Country][c.Protocol] == 0 || (c.SpeedKbps > 0 && countries[c.Country]["_speed:"+c.Protocol] == 0)
			if recordCountry(countries, c) && (newProtocol || time.Since(countryUpdate) >= 250*time.Millisecond) {
				showCountries()
			}
		}
		publish := func(checked int) {
			published = time.Now()
			if checked == reported && sortedRows == len(rows) && checked < len(pool) {
				return
			}
			mergeReports(rows, sortedRows)
			sortedRows = len(rows)
			reported = checked
			view := rows
			sources := counts
			if len(pending) > 0 {
				view = append([]result(nil), rows...)
				sources = map[string]int{}
				for k, v := range counts {
					sources[k] = v
				}
				for _, r := range prior.Servers {
					if r.Protocol != "tor" && !supportedVPN(r.Protocol) {
						continue
					}
					if _, ok := pending[r.ID]; ok {
						view = append(view, r)
						c := candidates[r.ID]
						sources[c.Source]++
						for _, src := range c.origins {
							sources[src]++
						}
					}
				}
				mergeReports(view, len(rows))
			}
			clear(countries)
			for _, r := range view {
				c := candidates[r.ID]
				recordCountry(countries, &candidate{result: r, manual: c != nil && c.manual})
			}
			showCountries()
			report := counters(checked)
			report["Servers"] = view
			report["Sources"] = sources
			saveData(g.path("routes.json"), report)
			if g.link != "" {
				saveData(g.rankFile("routes.json"), report)
			}
		}
		if g.link != "" || len(pending) > 0 || len(history) > 0 {
			publish(0)
		}
		saveProgress := func(checked int) {
			publish(checked)
			saveData(g.rankFile("excluded.json"), g.excluded)
			saveData(g.rankFile("country-history.json"), history)
			saveData(g.path("private-ids.json"), g.secret)
			saveData(g.path("verified.json"), g.retained)
			saveData(g.rankFile("misses.json"), misses)
			saveData(g.rankFile("scores.json"), g.previous)
			if g.exportReady {
				g.export()
			}
		}

		forget = func(dead *candidate) {
			delete(pending, dead.ID)
			g.excluded[dead.ID] = true
			delete(history, dead.ID)
			saveData(g.rankFile("excluded.json"), g.excluded)
			if g.exportReady {
				g.export()
			}
			reportedBefore := completed
			reported = -1
			idx := slices.IndexFunc(rows, func(r result) bool { return r.ID == dead.ID })
			if idx < 0 {
				publish(max(0, reportedBefore))
				return
			}
			row := rows[idx]
			// Replenish the standby pool even when another route took over.
			// Only verified winners reach this point. Bound repeated churn
			// within a sweep and keep the existing cooldown and worker limit.
			if row.Protocol != "tor" && firstOnly == 0 && !preview &&
				dead.raw != "" && recoveries[dead.ID] < 3 && ctx.Err() == nil {
				recoveries[dead.ID]++
				retries.addRecovery(dead, g.cooldown[dead.ID], g.cfg.Strategy == "eco")
				unstable++
			}
			if row.Protocol != "tor" && passed > 0 {
				passed--
				if row.Country == "" {
					unknown--
				} else {
					found[row.Country]--
					if found[row.Country] <= 0 {
						delete(found, row.Country)
					}
				}
			}
			rows = slices.Delete(rows, idx, idx+1)
			progress(completed)
			sortedRows = 0
			if counts[dead.Source] > 0 {
				counts[dead.Source]--
			}
			for _, src := range dead.origins {
				if counts[src] > 0 {
					counts[src]--
				}
			}
			publish(max(0, reportedBefore))
		}
		torReported := false
		record := func(c *candidate) {
			if c.ID == "tor" {
				torReported = true
			}
			if c.Protocol != "tor" {
				vpnOK = true
			}
			if c.Source == "personal" {
				delete(personalMisses, idOf(c.raw))
			}
			remember(c.result)
			g.previous[c.ID] = c.MS
			rows = append(rows, c.result)
			// Publish a new country or improved measurement before waiting for peers.
			announce(c)
			counts[c.Source]++
			for _, src := range c.origins {
				counts[src]++
			}
			if !c.private {
				publicOK = true
				delete(misses, c.ID)
				g.retained[c.ID] = c.raw
			}
		}
		// The owner alone changes the pool and the route. A slow peer never
		// blocks dispatch into another worker's free slot.
		type outcome struct {
			elapsed time.Duration
			c       *candidate
			ok      bool
		}
		ready := make(chan outcome)
		verified := make(chan result)
		launched, running := 0, 0
		busyReality := make(map[realityEndpoint]bool)
		activeReality := make(map[*candidate]realityEndpoint)
		var headStart <-chan time.Time
		width := 8
		slowCount, window := 0, 0
		congested := false
		if firstOnly > 0 {
			parallel = firstOnly
		}
		endFeeds := func() {
			lists = nil
			refreshAt = time.Now().Add(g.refreshDelay())
			if !previewStarted.IsZero() {
				refreshAt = previewStarted.Add(g.refreshDelay())
			}
			if sources, _ := g.sources(); len(sources) > 0 {
				g.logUpdate(fmt.Sprintf("Списки VPN · всего на проверку %d · из публичных списков %d · принято публичных источников %d · следующее обновление в %s", len(pool), publicQueued, publicLoaded, refreshAt.Format("15:04:05")))
			}
			progress(completed)
		}
		addFeed := func(item listResult) {
			g.applyList(item)
			extra := []*candidate{}
			for _, c := range load(false, item.key) {
				if candidates[c.ID] != nil || firstOnly > 0 && !g.permitted(c.ID) {
					continue
				}
				candidates[c.ID] = c
				extra = append(extra, c)
			}
			g.logUpdate(fmt.Sprintf("%s · добавлено в очередь %d · всего в обходе %d", g.listNameByKey(item.key), len(extra), len(pool)+len(extra)))
			if len(extra) > 0 {
				pool = append(pool[:launched], append(extra, pool[launched:]...)...)
				countPublic()
				arrange(pool[launched:])
				for _, c := range extra {
					if r, ok := cachedRows[c.ID]; ok {
						pending[r.ID] = r
					}
				}
				reported = -1
				publish(completed)
			} else {
				countPublic()
			}
			progress(completed)
		}
		for start := 0; start < len(pool) || lists != nil || !rechecksDone(); {
			if ctx.Err() != nil {
				return
			}
			if start == len(pool) && retrying == 0 && (len(retries) == 0 || time.Now().Before(retries[0].at)) {
				wait := time.Second
				if len(retries) > 0 {
					wait = min(wait, time.Until(retries[0].at))
				}
				select {
				case <-time.After(wait):
					health()
				case <-ctx.Done():
					return
				case item, ok := <-lists:
					if !ok {
						endFeeds()
					} else {
						addFeed(item)
					}
				case <-g.checkNow:
					health()
				}
				continue
			}
			if attempts := start + retried; attempts > 0 && attempts%parallel == 0 && (preview || g.cfg.Strategy == "eco") {
				pause := 100 * time.Millisecond
				if g.cfg.Strategy == "eco" {
					pause = time.Second
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(pause):
				}
			}
			limit := parallel
			if trace != nil && !preview && g.cfg.Strategy != "eco" && g.active == nil {
				limit = width
			} else if g.active != nil && g.active.Limited && !g.useful(g.active) {
				limit = max(1, parallel/3)
			} else if congested {
				limit = max(1, parallel/2)
			} else if trace != nil && !preview && g.active != nil && len(top) < 2 && g.cfg.Strategy != "eco" {
				limit = 8
			}
			// Interleave a due retry with new candidates. Never increase the
			// connection budget, and leave most slots for first attempts.
			for running < limit {
				var c *candidate
				if len(retries) > 0 && !time.Now().Before(retries[0].at) &&
					(launched == len(pool) && retrying < parallel || retrying == 0 && sinceRetry >= 3) {
					c = retries.take()
					candidates[c.ID] = c
					retrying++
					sinceRetry = 0
				} else if launched < len(pool) {
					if len(busyReality) > 0 {
						i := slices.IndexFunc(pool[launched:], func(next *candidate) bool { return !busyReality[next.realityEndpoint()] })
						if i < 0 {
							break
						}
						if i > 0 {
							next := pool[launched+i]
							copy(pool[launched+1:launched+i+1], pool[launched:launched+i])
							pool[launched] = next
						}
					}
					c = pool[launched]
					if endpoint := c.realityEndpoint(); endpoint.host != "" {
						busyReality[endpoint] = true
						activeReality[c] = endpoint
					}
					launched++
					sinceRetry++
				} else {
					break
				}
				if launched == 1 && !c.recheck && !preview && g.active == nil && order[c.ID] > 0 && len(pool) > 1 {
					// Keep the old winner first but never wait out a full timeout.
					headStart = time.After(300 * time.Millisecond)
					limit = 1
					g.logUpdate("VPN · " + linkLabel(g.link) + " · приоритет ID " + c.logID() + " · проверка перед подключением")
				}
				running++
				c.previousMS = g.previous[c.ID]
				if !c.recheck && c.Protocol != "tor" {
					c.preferredFamily = pending[c.ID].ServerFamily
				}
				c.congested = congested
				workers.Add(1)
				go func(c *candidate) {
					defer workers.Done()
					c.onVerified = func(r result) {
						select {
						case verified <- r:
						case <-ctx.Done():
						}
					}
					began := time.Now()
					ok := measure(ctx, c)
					c.onVerified = nil
					select {
					case ready <- outcome{time.Since(began), c, ok}:
					case <-ctx.Done():
						c.close()
					}
				}(c)
			}
			end := start + 1
			process := func() {
				var r outcome
				for r.c == nil {
					select {
					case <-ctx.Done():
						return
					case item, ok := <-lists:
						if !ok {
							endFeeds()
						} else {
							addFeed(item)
						}
					case <-headStart:
						headStart = nil
						end = start
						return
					case r = <-ready:
						headStart = nil
						running--
						if endpoint, ok := activeReality[r.c]; ok {
							delete(busyReality, endpoint)
							delete(activeReality, r.c)
						}
					case early := <-verified:
						if ctx.Err() != nil {
							return
						}
						if time.Now().Before(g.cooldown[early.ID]) {
							continue
						}
						remember(early)
						owner := candidates[early.ID]
						announce(&candidate{result: early, manual: owner.manual})
						if live := g.active; live != nil && live.parent == owner && (early.Country != "" || early.IP != "") {
							live.result = early
							g.selectRoute(live)
						}
						if !preview && trace != nil && len(top) < 2 && !slices.ContainsFunc(top, func(other *candidate) bool { return other.ID == early.ID }) && owner.live != nil && g.eligible(&candidate{result: early}) {
							// Hold a reference while quality measurements return on the worker.
							owner.users.Add(1)
							live := owner.earlyRoute(early)
							top = append(top, live)
							if g.active == nil {
								choose()
							}
						}
					case <-g.checkNow:
						health()
					}
				}
				if ctx.Err() != nil {
					r.c.close()
					return
				}
				window++
				if r.c.slow {
					slowCount++
				}
				if window == 8 {
					congested = slowCount >= 5
					if congested {
						width = max(4, width/2)
					}
					slowCount, window = 0, 0
				}
				if !congested && (!r.ok || !g.eligible(r.c)) && g.active == nil && (start+1)%width == 0 {
					width = min(32, width*2)
				}
				c := r.c
				recheck := c.recheck
				if recheck {
					// Replace the first result without counting the server twice.
					end = start
					retrying--
					retried++
					unstable--
					reported = -1
				}
				cachedRow, cached := pending[c.ID]
				delete(pending, c.ID)
				// A manual rotation may have changed the active route mid-sweep.
				// Keep the live instance if it already owns this identity.
				current := g.active
				same := current != nil && current.ID == c.ID
				if !same {
					for j, existing := range top {
						if existing.ID == c.ID {
							existing.close()
							top = append(top[:j], top[j+1:]...)
							break
						}
					}
				}
				if same && !r.ok && c.onlyEOF && g.recentTraffic(current) && (!current.Limited || g.useful(current)) {
					c.confirmed, c.uncertain = false, true
					c.details += " | действующий маршрут передаёт данные"
				}
				paused := time.Now().Before(g.cooldown[c.ID])
				// Never queue an unsuccessful public candidate again in this
				// sweep. Recovery of a live connection is handled separately.
				discard := !r.ok && !same && !paused && ctx.Err() == nil && c.publicCandidate()
				retryProven := discard && proven[c.ID] && recoveries[c.ID] < 3 && firstOnly == 0 && (!preview || g.cfg.Watch)
				if retryProven {
					discard = false
					recoveries[c.ID]++
					c.uncertain = true
					cached = false
					c.details += fmt.Sprintf(" | работал более 15 минут · повтор %d/3", recoveries[c.ID])
				} else if discard && (!preview || g.cfg.Watch) && firstOnly == 0 {
					if proven[c.ID] {
						delete(proven, c.ID)
						saveData(g.rankFile("proven.json"), proven)
					}
					delete(g.previous, c.ID)
					delete(history, c.ID)
					delete(misses, c.ID)
					if !protected[c.ID] {
						if _, stored := g.retained[c.ID]; stored {
							delete(g.retained, c.ID)
							saveData(g.path("verified.json"), g.retained)
						}
					}
				}
				skipRetry := discard && c.uncertain
				if skipRetry {
					c.uncertain = false
					c.details += " | без повтора до следующего обхода"
				}
				if retryProven || !recheck && (paused || c.uncertain) && (!c.publicCandidate() || same) && c.Protocol != "tor" &&
					firstOnly == 0 && (!preview || g.cfg.Watch) && ctx.Err() == nil {
					due := retries.add(c, g.cooldown[c.ID], g.cfg.Strategy == "eco")
					c.details += " | повтор в очереди · не раньше " + due.Format("15:04:05.000")
				} else if recheck && c.uncertain {
					c.details += " | повтор исчерпан · результат остаётся неопределённым"
				}
				if ctx.Err() == nil {
					if legacyVPNLog == "1" && (paused || c.uncertain) {
						c.details += fmt.Sprintf(" | Перепроверка %d", unstable+1)
					}
					services.add(c)
					services.trackRoute(c, r.ok && !paused)
					if paused || !r.ok {
						issues.note(c, paused)
					}
					g.logCheck(c, pass, end, len(pool), r.elapsed, r.ok, paused)
				}
				c.recheck = false
				if skipRetry {
					problems[c.problem]++
					c.close()
					return
				}
				if paused {
					unstable++
					problems["временная пауза после обрыва"]++
					c.close()
					return
				}
				if !r.ok || ctx.Err() != nil {
					if c.uncertain && ctx.Err() == nil {
						unstable++
						problems[c.problem]++
						if cached {
							pending[c.ID] = cachedRow
						}
						if same {
							healthAt = time.Time{}
						}
						c.close()
						return
					}
					if c.confirmed && !same {
						confirmedFailures[c.ID] = true
					}
					if ctx.Err() == nil {
						if !c.private {
							failed = append(failed, c.ID)
						} else if c.Source == "personal" && !same {
							personalFailed[idOf(c.raw)] = c.ID
						}
						if c.problem != "" && !same && c.Protocol != "tor" {
							if history[c.ID].Row.Country != "" || g.retained[c.ID] != "" {
								g.excluded[c.ID] = true
							}
							delete(history, c.ID)
						}
						if c.problem == "" {
							c.problem = "ошибка проверки"
						}
						problems[c.problem]++
						rejected[c.ID] = true
						delete(g.previous, c.ID)
						if cached && (len(pool) < 256 || time.Since(published) >= time.Second) {
							publish(end)
						}
						if same {
							healthAt = time.Time{}
						}
					}
					c.close()
					return
				}
				delete(g.excluded, c.ID)
				if same {
					keepVerifiedLocation(current.result, &c.result)
				}
				if recheck {
					recovered++
				}
				passed++
				if c.Country == "" {
					unknown++
					problems["HTTPS работает, страна не определена"]++
				} else {
					found[c.Country]++
				}
				record(c)
				if g.link != "" && passed == 1 {
					saveProgress(end)
				}
				if time.Since(published) >= reportInterval(len(rows)) {
					publish(end)
				}
				if preview || !g.eligible(c) {
					if same {
						healthAt = time.Time{}
					}
					c.close()
					return
				}
				if same {
					current.result = c.result
					current.qualityAt, current.bulkAt = c.qualityAt, c.bulkAt
					g.selectRoute(current)
					c.close()
					return
				}
				top = append(top, c)
				if firstOnly > 0 || c.SpeedKbps > 0 || g.active != nil && g.active.Limited || recovering || len(top) > 6 {
					choose()
				}

			}
			process()
			completed = end
			if firstOnly > 0 && g.active != nil {
				return
			}
			if ctx.Err() != nil {
				return
			}
			if !preview {
				if g.tor != nil && g.cfg.Mode == "mixed" && time.Now().After(torAt) && !slices.Contains(g.cfg.Rules, "block:tor") {
					torAt = time.Now().Add(period)
					found := false
					for _, e := range top {
						if e.ID == "tor" {
							found = true
						}
					}
					if !found && start > 0 {
						c := &candidate{result: result{ID: "tor", Protocol: "tor", Source: "Tor"}, live: g.tor, private: true}
						if measure(ctx, c) && ctx.Err() == nil {
							// The first probe can precede Tor bootstrap. Count the late
							// success once, even if the live shortlist later evicts it.
							if !torReported {
								record(c)
								publish(end)
							}
							if g.eligible(c) {
								top = append(top, c)
							} else {
								c.close()
							}
						} else {
							c.close()
						}
					}
				}
				if g.active != nil || end == len(pool) || end%parallel == 0 || trace != nil {
					choose()
				}
				health()
			}
			if ctx.Err() != nil {
				return
			}
			// A long tail of retries must not defer list refresh or persistence.
			more := end < len(pool) || !rechecksDone()
			requested := lists == nil && more && os.Remove(g.path("refresh")) == nil
			if requested {
				g.logUpdate("Списки VPN · запрошено внеплановое обновление")
			}
			refresh := lists == nil && more && (requested || !time.Now().Before(refreshAt))
			if g.takeImports() || refresh {
				// Insert new candidates before the untested tail without restarting the pass.
				var extra []*candidate
				for _, c := range load(refresh) {
					if candidates[c.ID] == nil {
						extra = append(extra, c)
					}
				}
				if ctx.Err() != nil {
					return
				}
				g.logUpdate(fmt.Sprintf("VPN · обход %d продолжается · добавлено в очередь %d · всего %d", pass, len(extra), len(pool)+len(extra)))
				if len(extra) > 0 {
					for _, c := range extra {
						candidates[c.ID] = c
					}
					pool = append(pool[:launched], append(extra, pool[launched:]...)...)
					arrange(pool[launched:])
				}
				countPublic()
			}
			if more && (len(rows) > 0 || end >= 64) && time.Now().After(persist) {
				saveProgress(end)
				persist = time.Now().Add(2 * time.Minute)
			}
			// Retries do not advance end. Flush the first and final totals, then
			// throttle intermediate snapshots even when the count reads 100%.
			newTotal := end > start && (end == len(pool) || end <= 64 && end%parallel == 0)
			if newTotal || end == len(pool) && rechecksDone() || time.Since(progressAt) >= time.Second {
				progress(end)
				progressAt = time.Now()
			}
			start = end
		}
		if firstOnly > 0 {
			return
		}
		// Count only independent completed passes with a working non-Tor peer.
		if ctx.Err() != nil {
			return
		}
		if vpnOK && slices.ContainsFunc(rows, func(row result) bool { return row.Protocol != "tor" }) {
			for id := range rejected {
				h, ok := history[id]
				if !ok || g.active != nil && g.active.ID == id {
					continue
				}
				if h.Missed {
					delete(history, id)
				} else {
					h.Missed = true
					history[id] = h
				}
			}
			for hash, id := range personalFailed {
				if protected[id] || g.active != nil && g.active.ID == id {
					continue
				}
				personalMisses[hash]++
				if confirmedFailures[id] || personalMisses[hash] >= 2 {
					g.removed[hash] = true
					delete(personalMisses, hash)
				}
			}
			if len(g.removed) > 0 && len(personalFailed) > 0 {
				saveData(g.path("removed-personal.json"), g.removed)
			}
			saveData(g.rankFile("personal-misses.json"), personalMisses)
		}
		// An outage is not evidence that every cached endpoint expired.
		// Require a working peer and either a definite failure or two failed sweeps.
		if publicOK {
			for _, id := range failed {
				if _, stored := g.retained[id]; !stored || protected[id] || proven[id] {
					continue
				}
				misses[id]++
				if confirmedFailures[id] || misses[id] >= 2 {
					delete(g.retained, id)
					delete(misses, id)
				}
			}
		}
		for id := range history {
			if candidates[id] == nil {
				delete(history, id)
			}
		}
		saveProgress(len(pool))
		if len(pool) > 0 {
			g.logIssues(pass, issues)
			g.logServices(pass, services)
			g.logUpdate(fmt.Sprintf("VPN · обход %d завершён за %s · проверено %d · работают %d · стран %d · без страны %d · ошибок %d · Перепроверка %d · повторно проверено %d, из них заработали %d", pass, time.Since(startedPass).Round(time.Millisecond), len(pool), passed, len(found), unknown, max(0, len(pool)-passed-unstable), unstable, retried, recovered))
		}
		prior.Servers = slices.Clone(rows)
		if preview && !g.cfg.Watch {
			saveData(g.path("done"), true)
			return
		}
		avoid = ""
		if g.active != nil {
			recoveryDelay = 0
		}
		if retryImmediately && g.active == nil {
			checkAt = time.Time{}
			continue
		}
		checkAt = time.Now().Add(interval)
		if recoveryDelay > 0 && g.active == nil {
			checkAt = time.Now().Add(recoveryDelay)
			recoveryDelay = min(20*time.Second, 2*recoveryDelay)
		} else if len(rows) == 0 {
			checkAt = time.Now().Add(20 * time.Second)
			if preview || g.cfg.Strategy == "eco" {
				checkAt = time.Now().Add(90 * time.Second)
			}
		}
	}
}

// Only alter the outer transport of supported VPN profiles. No direct
// fallback for user traffic. The adapter sits below the TLS implementation.
func (cfg ProfileOptions) configureTransport(c *candidate) {
	switch c.Protocol {
	case "vless", "shadowsocks":
	default:
		return
	}
	if cfg.Igareck && c.publicCandidate() && c.ServerFamily == "IPv4" {
		c.options["detour"] = "igareck-tcp"
		c.details += " | Igareck TCP"
		return
	}
	if cfg.AssistTLS && c.Protocol == "shadowsocks" {
		c.options["detour"] = "plastun-ss"
		c.details += " | Anti-DPI · Shadowsocks TCP"
		return
	}
	if !cfg.AssistTLS {
		return
	}
	tls, _ := c.options["tls"].(fields)
	if tls["enabled"] == true {
		c.options["detour"] = "plastun-stream"
		c.details += " | Anti-DPI · Plastun Stream"
	} else {
		c.details += " | исходный транспорт"
	}
}
