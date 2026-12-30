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
	"net"
	"net/http"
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
	Dir      string   `json:"dir"`
	Starter  string   `json:"starter,omitempty"`
	Mode     string   `json:"mode"`
	Country  string   `json:"country,omitempty"`
	Strategy string   `json:"strategy,omitempty"`
	Links    []string `json:"links,omitempty"`
	Imported []string `json:"imported,omitempty"`
	Rules    []string `json:"rules,omitempty"`
	Watch    bool     `json:"watch,omitempty"`
	Preview  bool     `json:"preview,omitempty"`
	Interval int      `json:"interval,omitempty"`
}
type result struct {
	ID, Protocol, Country, IP, Source string
	SpeedKbps, Stability              int64
	MS, Score                         int64
}
type candidate struct {
	onVerified func(result)
	previousMS int64
	qualityAt  time.Time
	users      atomic.Int64
	retired    atomic.Bool
	once       sync.Once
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
	retained    map[string]string
	removed     map[string]bool
	secret      map[string]bool
	cache       map[string][]string
	last        string
	exportReady bool
	previous    map[string]int64
}

var feeds = []string{
	"https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/verified.txt",
	"https://raw.githubusercontent.com/mrdevmohamed/v2ray-configs/main/All_Configs_Sub.txt",
	"https://raw.githubusercontent.com/CaptchaQ/vless-servers/main/working_all.txt",
	"https://raw.githubusercontent.com/mehrtat/vless-collector/main/vless.txt",
	"https://raw.githubusercontent.com/slxkware/Vless-list/main/White%20Vless.txt",
	"https://nyrokume.github.io/vless-hub/sub/all.txt",
}

func newProfiles(ctx context.Context, r adapter.Router, l log.ContextLogger, tag string, c ProfileOptions) (adapter.Outbound, error) {
	if c.Dir == "" || c.Mode == "" {
		return nil, os.ErrInvalid
	}
	deps := []string{"direct"}
	if !c.Preview && c.Mode == "mixed" {
		deps = append(deps, "tor")
	}
	return &profiles{firstRoute: make(chan struct{}), checkNow: make(chan struct{}, 1), Adapter: outbound.NewAdapter("plastun-profiles", tag, []string{N.NetworkTCP}, deps), ctx: ctx, router: r, logger: l, cfg: c}, nil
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
	go func() { defer close(done); g.runRanking(ctx, g.probe, g.trace) }()
	s.Add(func() error { cancel(); <-done; return nil })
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
	c := g.active
	if c != nil {
		c.users.Add(1)
	}
	g.mu.RUnlock()
	if c == nil {
		return nil, errors.New("no verified route")
	}
	conn, err := c.live.DialContext(ctx, network, d)
	g.mu.RLock()
	if g.active == c {
		if err != nil && ctx.Err() == nil {
			if g.failures.Add(1) == 3 {
				select {
				case g.checkNow <- struct{}{}:
				default:
				}
			}
		} else if err == nil {
			g.failures.Store(0)
		}
	}
	g.mu.RUnlock()
	if err != nil {
		c.release()
		return nil, err
	}
	return &poolConn{Conn: conn, release: c.release}, nil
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
func get(ctx context.Context, d adapter.Outbound, target string, limit int64) string {
	req, e := http.NewRequestWithContext(ctx, "GET", target, nil)
	if e != nil || req.URL.Scheme != "https" {
		return ""
	}
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp", M.ParseSocksaddr(address))
	}}
	defer tr.CloseIdleConnections()
	res, e := tr.RoundTrip(req)
	if e != nil {
		return ""
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return ""
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if e != nil || int64(len(b)) > limit {
		return ""
	}
	return string(b)
}
func safeIP(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a) && !netip.MustParsePrefix("198.18.0.0/15").Contains(a)
}
func (g *profiles) activate(ctx context.Context, c *candidate) bool {
	if c.live != nil {
		return true
	}
	p := c.options
	if !c.private || c.Source == "subscription" {
		host := p["server"].(string)
		a, e := netip.ParseAddr(host)
		if e != nil {
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				return false
			}
			a = ips[0]
		}
		if !safeIP(a) {
			return false
		}
		p["server"] = a.String()
	}
	registry := service.FromContext[adapter.OutboundRegistry](g.ctx)
	opts, ok := registry.CreateOptions(c.Protocol)
	if !ok {
		return false
	}
	b, _ := json.Marshal(p)
	if json.Unmarshal(b, opts) != nil {
		return false
	}
	ob, err := registry.CreateOutbound(g.ctx, g.router, g.logger, "profile-"+c.ID, c.Protocol, opts)
	if err != nil {
		return false
	}
	s := adapter.NewScope(g.ctx, g.logger)
	if obj, ok := ob.(adapter.Lifecycle); ok {
		for _, stage := range adapter.ListStartStages {
			if s.Start(c.ID, obj, stage) != nil {
				s.Close()
				return false
			}
		}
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
func (c *candidate) close() {
	if c == nil {
		return
	}
	c.retired.Store(true)
	if c.users.Load() == 0 {
		c.once.Do(func() {
			if c.scope != nil {
				c.scope.Close()
			}
		})
	}
}

const traceURL = "https://www.cloudflare.com/cdn-cgi/trace"
const backupTraceURL = "https://api.myip.com/"

func traceResult(body string) (string, string) {
	var ip, loc string
	if strings.HasPrefix(strings.TrimSpace(body), "{") {
		var value struct{ IP, CC string }
		if json.Unmarshal([]byte(body), &value) != nil {
			return "", ""
		}
		ip, loc = value.IP, value.CC
	} else {
		for _, line := range strings.Split(body, "\n") {
			key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
			switch key {
			case "ip":
				ip = value
			case "loc":
				loc = value
			}
		}
	}
	a, err := netip.ParseAddr(ip)
	loc = strings.ToUpper(loc)
	if err != nil || !safeIP(a.Unmap()) || len(loc) != 2 || loc[0] < 'A' || loc[0] > 'Z' || loc[1] < 'A' || loc[1] > 'Z' || loc == "XX" || loc == "ZZ" {
		return "", ""
	}
	return ip, loc
}

func routeTrace(ctx context.Context, fetch func(context.Context, string) string) (string, string, int64) {
	for _, target := range []string{traceURL, backupTraceURL} {
		if ctx.Err() != nil {
			break
		}
		at := time.Now()
		request, cancel := context.WithTimeout(ctx, 4*time.Second)
		ip, loc := traceResult(fetch(request, target))
		cancel()
		if ip != "" {
			return ip, loc, max(time.Since(at).Milliseconds(), int64(1))
		}
	}
	return "", "", 0
}

// Also used for the first route: a TLS handshake alone cannot prove
// the server forwards an HTTPS request and returns a valid response.
func (g *profiles) trace(ctx context.Context, c *candidate) bool {
	if !g.activate(ctx, c) {
		return false
	}
	ip, loc, ms := routeTrace(ctx, func(t context.Context, url string) string { return get(t, c.live, url, 8192) })
	if ip == "" {
		return false
	}
	// Record only the first validated HTTPS trace over the actual Tor outbound.
	// MIXED can already be carrying traffic through another protocol.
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
	ctx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	if !g.trace(ctx, c) {
		return false
	}
	if c.onVerified != nil {
		c.onVerified(c.result)
	}
	ms := c.MS
	if g.cfg.Strategy == "auto" || g.cfg.Strategy == "" {
		if past := c.previousMS; past > 0 {
			c.Score = (ms*3 + past) / 4
		}
	}
	if time.Since(c.qualityAt) >= 5*time.Minute {
		c.qualityAt = time.Now()
		c.SpeedKbps, c.Stability = 0, 0
		var times []int64
		size := int64(16384)
		target := "https://speed.cloudflare.com/__down?bytes=16384"
		for i := 0; i < 3 && ctx.Err() == nil; i++ {
			t := time.Now()
			sample := get(ctx, c.live, target, size)
			if i == 0 && int64(len(sample)) != size && ctx.Err() == nil && g.cfg.Strategy != "eco" {
				target = "https://raw.githubusercontent.com/thecommonrussianbear/plastun/150d00c2a9be9ce6ac9f6d456b1bd3b8dd4f7f98/docs/screenshots/android.png"
				size = 57609
				t = time.Now()
				sample = get(ctx, c.live, target, size)
			}
			if int64(len(sample)) != size {
				break
			}
			times = append(times, max(int64(1), time.Since(t).Milliseconds()))
		}
		if len(times) == 3 {
			sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
			c.SpeedKbps = size * 8 / times[1]
			c.Stability = 100 * times[0] / times[2]
		}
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
func (g *profiles) allowed(k string) bool {
	switch g.cfg.Mode {
	case "mixed", "auto":
		return k != "socks" && k != "http"
	case "manual":
		return true
	case "proxy":
		return k != "vless" && k != "tor"
	}
	return g.cfg.Mode == k
}

type listResult struct {
	key   string
	lines []string
}

func (g *profiles) fetchLists(ctx context.Context, sources []string) <-chan listResult {
	results := make(chan listResult, len(sources))
	var wg sync.WaitGroup
	for _, link := range sources {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()
			body := strings.TrimSpace(get(t, g.direct, link, 4<<20))
			if !strings.Contains(body, "://") {
				body = decode64(body)
			}
			lines := strings.Split(body, "\n")
			for _, line := range lines {
				if len(line) > 16384 {
					continue
				}
				if _, parsed := parseServer(canonical(line)); parsed != nil {
					results <- listResult{idOf(link), lines}
					return
				}
			}
		}()
	}
	go func() { wg.Wait(); close(results) }()
	return results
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

// The owner of the ranking publishes the first usable connection. Workers
// only touch their own outbound. List downloads continue after publication.
func (g *profiles) connectFirst(ctx context.Context, parallel int, lists <-chan listResult, trace func(context.Context, *candidate) bool) {
	// Bound the initial pass even when no exit matches the country.
	// The regular sweep will continue checking every route.
	probeCtx, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	completed := make(chan *candidate, parallel)
	seen := map[string]bool{}
	var queue []*candidate
	enqueue := func() {
		for _, c := range g.load(ctx, false) {
			if seen[c.ID] || !g.permitted(c.ID) {
				continue
			}
			seen[c.ID] = true
			queue = append(queue, c)
		}
		interleaveSources(queue)
		sort.SliceStable(queue, func(i, j int) bool {
			a, b := g.previous[queue[i].ID], g.previous[queue[j].ID]
			if a == 0 && b == 0 {
				return g.retained[queue[i].ID] != "" && g.retained[queue[j].ID] == ""
			}
			return a > 0 && (b == 0 || a < b)
		})
	}
	enqueue()
	running := 0
	// Coalesce feed arrivals while all trial slots are occupied. Re-parsing a
	// large pool here would delay delivery of an already connected outbound.
	pending := false
	for {
		if pending && g.active == nil && probeCtx.Err() == nil && running < parallel {
			pending = false
			enqueue()
		}
		for g.active == nil && probeCtx.Err() == nil && running < parallel && len(queue) > 0 {
			c := queue[0]
			queue = queue[1:]
			running++
			go func() {
				t, cancel := context.WithTimeout(probeCtx, 9*time.Second)
				defer cancel()
				if !trace(t, c) {
					c.close()
					completed <- nil
					return
				}
				completed <- c
			}()
		}
		if running == 0 && lists == nil {
			return
		}
		select {
		case c := <-completed:
			running--
			if c != nil && ctx.Err() == nil && g.active == nil && g.eligible(c) {
				g.selectRoute(c)
				// Publish the measured country before slow feeds or speed tests finish.
				if c.Country != "" && c.MS > 0 {
					countries := map[string]map[string]int64{}
					readData(g.path("countries.json"), &countries)
					if countries == nil {
						countries = map[string]map[string]int64{}
					}
					recordCountry(countries, c)
					saveData(g.path("countries.json"), countries)
				}
				stop()
			} else {
				c.close()
			}
		case item, ok := <-lists:
			if !ok {
				lists = nil
				continue
			}
			g.cache[item.key] = item.lines
			pending = true
		}
	}
}

// Keep the order within each feed but try the first server of each
// before consuming a long prefix of unreachable servers from one feed.
func interleaveSources(pool []*candidate) {
	next := make(map[string]int)
	depth := make(map[*candidate]int, len(pool))
	for _, c := range pool {
		depth[c] = next[c.Source]
		next[c.Source]++
	}
	sort.SliceStable(pool, func(i, j int) bool { return depth[pool[i]] < depth[pool[j]] })
}

func (g *profiles) load(ctx context.Context, refresh bool) []*candidate {
	var pool []*candidate
	seen := map[string]*candidate{}
	firstPersonal := true
	add := func(raw, src string, private bool) {
		raw = canonical(raw)
		if raw == "" || len(raw) > 16384 {
			return
		}
		kind, p := parseServer(raw)
		if p == nil {
			return
		}
		b, _ := json.Marshal(p)
		key := idOf(kind + string(b))
		id := key[:16]
		if private {
			g.secret[key] = true
			delete(g.retained, id)
		}
		manual := src == "personal" && !g.removed[idOf(raw)] && firstPersonal && !slices.Contains(g.cfg.Rules, "block:"+id)
		if manual {
			firstPersonal = false
		}
		if (src == "personal" && g.removed[idOf(raw)]) || !g.allowed(kind) {
			return
		}
		if prior := seen[id]; prior != nil {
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
			return
		}
		c := &candidate{result: result{ID: id, Protocol: kind, Source: src}, options: p, raw: raw, private: private, manual: manual}
		seen[id] = c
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
			g.cache[item.key] = item.lines
		}
	}
	for i, s := range sources {
		if i < personal && len(g.cache[idOf(s)]) == 0 {
			g.exportReady = false
		}
		src := "subscription"
		if i >= personal {
			u, _ := url.Parse(s)
			src = strings.Split(u.Path, "/")[1]
			if u.Hostname() == "nyrokume.github.io" {
				src = "Nyrokume"
			}
		}
		for _, line := range g.cache[idOf(s)] {
			add(line, src, i < personal)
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
	size := 0
	for _, s := range g.retained {
		kind, p := parseServer(s)
		b, _ := json.Marshal(p)
		if p != nil && !g.secret[idOf(kind+string(b))] {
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
func (g *profiles) selectRoute(c *candidate, cause ...string) {
	g.mu.Lock()
	old := g.active
	g.active = c
	if old != nil && c == nil && g.firstRoute == nil {
		// Bound new dials during recovery just like the initial connection.
		g.firstRoute = make(chan struct{})
	}
	if c != nil && g.firstRoute != nil {
		close(g.firstRoute)
		g.firstRoute = nil
	}
	if old != c {
		g.failures.Store(0)
	}
	g.mu.Unlock()
	if old != c && (c != nil || len(cause) > 0) {
		reason := "первое подключение"
		if len(cause) > 0 {
			reason = cause[0]
		}
		describe := func(x *candidate) string {
			if x == nil {
				return "нет маршрута"
			}
			return fmt.Sprintf("%s %s %d кбит/с %d мс", x.Protocol, x.Country, x.SpeedKbps, x.MS)
		}
		line := fmt.Sprintf("%s VPN %s: %s → %s", time.Now().Format(time.RFC3339), reason, describe(old), describe(c))
		if g.logger != nil {
			g.logger.Info(line)
		}
		if g.cfg.Dir != "" {
			path := g.path("switches.log")
			flags := os.O_APPEND | os.O_CREATE | os.O_WRONLY
			if st, e := os.Stat(path); e == nil && st.Size() >= 65536 {
				flags = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
			}
			if f, e := os.OpenFile(path, flags, 0600); e == nil {
				fmt.Fprintln(f, line)
				f.Close()
			}
		}
	}
	var info result
	if c != nil {
		info = c.result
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

func (g *profiles) shouldSwitch(next, current *candidate) bool {
	if next == current || !g.faster(next, current) {
		return false
	}
	if g.cfg.Strategy != "latency" && g.cfg.Strategy != "eco" && next.SpeedKbps > 0 {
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
	for _, link := range links {
		if !seen[link] {
			g.cfg.Imported = append(g.cfg.Imported, link)
			seen[link] = true
		}
	}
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
	readData(g.path("scores.json"), &g.previous)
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
	g.cache = map[string][]string{}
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
		if !preview {
			g.selectRoute(nil)
		}
		for _, c := range top {
			c.close()
		}
	}()
	var refreshAt, checkAt, healthAt, torAt time.Time
	load := func(refresh bool) []*candidate {
		pool := g.load(ctx, refresh)
		if refresh {
			refreshAt = time.Now().Add(g.refreshDelay())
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
	readData(g.path("personal-misses.json"), &personalMisses)
	if personalMisses == nil {
		personalMisses = map[string]int{}
	}
	misses := map[string]int{}
	var savedMisses map[string]int
	readData(g.path("misses.json"), &savedMisses)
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
	g.readStarter()
	if !preview && trace != nil {
		sources, _ := g.sources()
		g.connectFirst(ctx, parallel, g.fetchLists(ctx, sources), trace)
		if g.active != nil {
			top = append(top, g.active)
			healthAt = time.Now().Add(period)
		}
		// Reuse downloaded lists for the full sweep, including the winner.
		refreshAt = time.Now().Add(g.refreshDelay())
	}
	recovering := false
	choose := func() {
		sort.SliceStable(top, func(i, j int) bool { return g.faster(top[i], top[j]) })
		for _, c := range top {
			if c.ID == avoid && len(top) > 1 {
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
		if g.active == nil || time.Now().Before(healthAt) && g.failures.Load() < 3 {
			return
		}
		healthAt = time.Now().Add(period)
		old := g.active
		ok := measure(ctx, old)
		// A failed IP lookup alone does not mean the tunnel stopped working.
		if !ok && trace != nil && g.cfg.Country == "" && ctx.Err() == nil {
			score := old.Score
			ok = trace(ctx, old)
			old.Score = score
		}
		if !ok || !g.eligible(old) {
			if ctx.Err() != nil {
				return
			}
			// If both location providers failed, verify actual HTTPS transfer
			// before discarding the last usable automatic VPN route.
			if !ok && len(top) == 1 && g.cfg.Country == "" && old.Protocol != "tor" &&
				old.live != nil && g.failures.Load() < 3 && g.eligible(old) {
				t, cancel := context.WithTimeout(ctx, 5*time.Second)
				body := get(t, old.live, "https://speed.cloudflare.com/__down?bytes=1024", 1024)
				cancel()
				if len(body) == 1024 {
					g.failures.Store(0)
					return
				}
			}
			// A failed route has no performance threshold. Publish the best
			// surviving verified route before any disk cleanup or new probes.
			avoid = ""
			top = slices.DeleteFunc(top, func(c *candidate) bool { return c == old })
			var backup *candidate
			for _, c := range top {
				if g.eligible(c) && (backup == nil || c.SpeedKbps > backup.SpeedKbps ||
					c.SpeedKbps == backup.SpeedKbps && c.MS < backup.MS) {
					backup = c
				}
			}
			g.selectRoute(backup, "маршрут недоступен")
			old.close()
			delete(g.previous, old.ID)
			if forget != nil {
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
		}
		choose()
	}
	var pass int
	var prior struct{ Servers []result }
	readData(g.path("routes.json"), &prior)
	// Country history is never used as a dial target or a live standby.
	type observation struct {
		Row    result
		Missed bool
	}
	history := map[string]observation{}
	readData(g.path("country-history.json"), &history)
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
		if _, ok := history[r.ID]; !ok {
			remember(r)
		}
	}
	if g.active != nil {
		remember(g.active.result)
	}
	for ctx.Err() == nil {
		now := time.Now()
		if os.Remove(g.path("refresh")) == nil {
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
		pool := load(!now.Before(refreshAt))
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
		score := func(c *candidate) int64 {
			if old != nil && old.ID == c.ID {
				return -2
			}
			if c.Protocol == "tor" {
				return -1
			}
			if s := g.previous[c.ID]; s > 0 {
				return s
			}
			if g.retained[c.ID] != "" {
				return 1 << 59
			}
			return 1 << 60
		}
		interleaveSources(pool)
		sort.SliceStable(pool, func(i, j int) bool { return score(pool[i]) < score(pool[j]) })
		rows := []result{}
		pass++
		// Cached measurements are display-only. Never dial an unverified cached row.
		pending := map[string]result{}
		candidates := map[string]*candidate{}
		for _, c := range pool {
			candidates[c.ID] = c
		}
		for _, r := range prior.Servers {
			if c := candidates[r.ID]; c != nil && g.previous[r.ID] > 0 {
				pending[r.ID] = r
			}
		}
		progress := func(n int) {
			saveData(g.path("progress.json"), fields{"Pass": pass, "Checked": n, "Total": len(pool), "Working": len(rows) + len(pending), "At": time.Now().Unix()})
		}
		progress(0)
		counts := map[string]int{}
		var persist time.Time
		var failed []string
		personalFailed := map[string]string{}
		vpnOK := false
		publicOK := false
		var published, progressAt time.Time
		sortedRows, reported := 0, -1
		countries := map[string]map[string]int64{}
		rejected := map[string]bool{}
		for id := range history {
			if candidates[id] == nil {
				delete(history, id)
			}
		}
		// Use a last known measurement only while there is no healthy alternative.
		var countryUpdate time.Time
		showCountries := func() {
			countryUpdate = time.Now()
			fallback := map[string]map[string]int64{}
			for id, h := range history {
				if countries[h.Row.Country] == nil && candidates[id] != nil {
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
			saveData(g.path("routes.json"), fields{"Pass": pass, "Servers": view, "Sources": sources, "Checked": checked, "Total": len(pool), "Working": len(view), "At": time.Now().Unix()})
		}
		if len(pending) > 0 || len(history) > 0 {
			publish(0)
		}
		saveProgress := func(checked int) {
			publish(checked)
			saveData(g.path("country-history.json"), history)
			saveData(g.path("private-ids.json"), g.secret)
			saveData(g.path("verified.json"), g.retained)
			saveData(g.path("misses.json"), misses)
			saveData(g.path("scores.json"), g.previous)
			if g.exportReady {
				g.export()
			}
		}

		forget = func(dead *candidate) {
			if _, ok := history[dead.ID]; !ok {
				remember(dead.result)
			}
			delete(pending, dead.ID)
			reportedBefore := reported
			reported = -1
			idx := slices.IndexFunc(rows, func(r result) bool { return r.ID == dead.ID })
			if idx < 0 {
				publish(max(0, reportedBefore))
				return
			}
			rows = slices.Delete(rows, idx, idx+1)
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
		for start := 0; start < len(pool); {
			if start > 0 && (preview || g.cfg.Strategy == "eco") {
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
			end := min(len(pool), start+parallel)
			batch := pool[start:end]
			type outcome struct {
				c  *candidate
				ok bool
			}
			ready := make(chan outcome, len(batch))
			verified := make(chan result)
			for _, c := range batch {
				c.previousMS = g.previous[c.ID]
				go func(c *candidate) {
					c.onVerified = func(r result) {
						select {
						case verified <- r:
						case <-ctx.Done():
						}
					}
					ok := measure(ctx, c)
					c.onVerified = nil
					ready <- outcome{c, ok}
				}(c)
			}
			for i := range batch {
				var r outcome
				for r.c == nil {
					select {
					case r = <-ready:
					case early := <-verified:
						remember(early)
						announce(&candidate{result: early, manual: candidates[early.ID].manual})
					case <-g.checkNow:
						health()
					}
				}
				c := r.c
				_, cached := pending[c.ID]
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
				if !r.ok || ctx.Err() != nil {
					if ctx.Err() == nil {
						if !c.private {
							failed = append(failed, c.ID)
						} else if c.Source == "personal" && !same {
							personalFailed[idOf(c.raw)] = c.ID
						}
						rejected[c.ID] = true
						delete(g.previous, c.ID)
						if cached && time.Since(published) >= reportInterval(len(rows)) {
							publish(start + i + 1)
						}
						if same {
							healthAt = time.Time{}
						}
					}
					c.close()
					continue
				}
				record(c)
				if time.Since(published) >= reportInterval(len(rows)) {
					publish(start + i + 1)
				}
				if preview || !g.eligible(c) {
					if same {
						healthAt = time.Time{}
					}
					c.close()
					continue
				}
				if same {
					current.result = c.result
					current.qualityAt = c.qualityAt
					g.selectRoute(current)
					c.close()
					continue
				}
				top = append(top, c)
				if g.active == nil || g.faster(c, g.active) {
					choose()
				}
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
				choose()
				health()
			}
			if ctx.Err() != nil {
				return
			}
			// At the end of a pass the outer loop owns the next refresh.
			refresh := end < len(pool) && (os.Remove(g.path("refresh")) == nil || !time.Now().Before(refreshAt))
			if g.takeImports() || refresh {
				// Insert new candidates before the untested tail without restarting the pass.
				seen := map[string]bool{}
				for _, c := range pool {
					seen[c.ID] = true
				}
				var extra []*candidate
				for _, c := range load(refresh) {
					if !seen[c.ID] {
						extra = append(extra, c)
					}
				}
				if ctx.Err() != nil {
					return
				}
				if len(extra) > 0 {
					for _, c := range extra {
						candidates[c.ID] = c
					}
					pool = append(pool[:end], append(extra, pool[end:]...)...)
				}
			}
			if end < len(pool) && (len(rows) > 0 || end >= 64) && time.Now().After(persist) {
				saveProgress(end)
				persist = time.Now().Add(2 * time.Minute)
			}
			if end == len(pool) || time.Since(progressAt) >= time.Second {
				progress(end)
				progressAt = time.Now()
			}
			start = end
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
				if g.active != nil && g.active.ID == id {
					continue
				}
				personalMisses[hash]++
				if personalMisses[hash] >= 2 {
					g.removed[hash] = true
					delete(personalMisses, hash)
				}
			}
			if len(g.removed) > 0 && len(personalFailed) > 0 {
				saveData(g.path("removed-personal.json"), g.removed)
			}
			saveData(g.path("personal-misses.json"), personalMisses)
		}
		// An outage is not evidence that every cached endpoint expired.
		// Only retire after two independent failed sweeps with a working public peer.
		if publicOK {
			for _, id := range failed {
				if _, stored := g.retained[id]; !stored {
					continue
				}
				misses[id]++
				if misses[id] >= 2 {
					delete(g.retained, id)
					delete(misses, id)
				}
			}
		}
		saveProgress(len(pool))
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
