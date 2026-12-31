package torunix

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// The only URLs allowed into the shared journal. Every service has a
// different operator. A speed-only response cannot verify a new route.
type serviceKind uint8

const (
	textCheck serviceKind = iota
	locationCheck
	sampleCheck
	speedOnly
)

type serviceSpec struct {
	url, name string
	kind      serviceKind
	expected  string
	size      int64
}

const (
	fedoraURL = "https://fedoraproject.org/static/hotspot.txt"
	appleURL  = "https://www.apple.com/library/test/success.html"
	robotsURL = "https://httpbin.org/robots.txt"
	amazonURL = "https://checkip.amazonaws.com/"
	whoURL    = "https://ipwho.is/"
	bunURL    = "https://httpbun.com/ip"
	bingoURL  = "https://httpbingo.org/bytes/57609"
	sseURL    = "https://sse-testcenter.org/download/100k.bin"
)

var probeServices = [...]serviceSpec{
	{connectivityURL, "Firefox", textCheck, "success", 0},
	{traceURL, "ipify", locationCheck, "", 0},
	{backupTraceURL, "ident", locationCheck, "", 0},
	{sampleURL, "GitHub", sampleCheck, "", 57609},
	{sampleMirror, "jsDelivr", sampleCheck, "", 57609},
	{fedoraURL, "Fedora", textCheck, "OK", 0},
	{appleURL, "Apple", textCheck, "<html><head><title>success</title></head><body>success</body></html>", 0},
	{robotsURL, "httpbin", textCheck, "User-agent: *\nDisallow: /deny", 0},
	{amazonURL, "AWS", locationCheck, "", 0},
	{"https://ifconfig.me/ip", "ifconfig.me", locationCheck, "", 0},
	{"https://ipinfo.io/ip", "IPinfo", locationCheck, "", 0},
	{whoURL, "ipwho.is", locationCheck, "", 0},
	{bunURL, "httpbun", locationCheck, "", 0},
	{bingoURL, "HTTPBingo", speedOnly, "", 57609},
	{sseURL, "SSE TestCenter", speedOnly, "a1527544f5919e9169e8ad4b759707a3b586750bb02270d0effb8d433489f671", 102400},
}

const serviceCount = len(probeServices)

func probeIndex(target string) int {
	for i := range probeServices {
		if probeServices[i].url == target {
			return i
		}
	}
	return -1
}

func probeLabel(target string) string {
	i := probeIndex(target)
	if i < 0 {
		return "HTTPS"
	}
	s := probeServices[i]
	purpose := "проверка текста"
	switch s.kind {
	case locationCheck:
		purpose = "выходной IP"
		if target == backupTraceURL || target == whoURL {
			purpose += " и страна"
		}
	case sampleCheck:
		purpose = "контрольная загрузка"
		if target == sampleMirror {
			purpose = "зеркало загрузки"
		}
	case speedOnly:
		purpose = "замер скорости"
	}
	return target + " · " + purpose + " · " + s.name
}

// HTML captive portals, a proxy error page and JSON from a different
// API must not be mistaken for replies from a known service.
func (s serviceSpec) validContent(body string) bool {
	if s.size != 0 {
		if int64(len(body)) != s.size {
			return false
		}
		return s.expected == "" || fmt.Sprintf("%x", sha256.Sum256([]byte(body))) == s.expected
	}
	if s.kind != textCheck {
		return false
	}
	text := strings.TrimSpace(strings.ReplaceAll(body, "\r\n", "\n"))
	if s.url == appleURL {
		text = strings.ToLower(strings.Join(strings.Fields(text), ""))
	}
	return text == s.expected
}

func (s serviceSpec) location(body string) (string, string) {
	if s.kind != locationCheck {
		return "", ""
	}
	switch s.url {
	case traceURL, backupTraceURL:
		return traceResult(body)
	case whoURL:
		var v struct{ Success bool }
		if json.Unmarshal([]byte(body), &v) != nil || !v.Success {
			return "", ""
		}
		return traceResult(body)
	case bunURL:
		var v struct{ Origin string }
		if json.Unmarshal([]byte(body), &v) != nil {
			return "", ""
		}
		body = v.Origin
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(body))
	if err != nil || ip.Zone() != "" || !safeIP(ip) {
		return "", ""
	}
	return ip.Unmap().String(), ""
}

// Process-local, per VPN/preview instance. No addresses, links or user
// traffic leave the worker. Keep a small, bounded set of independent witnesses.
type serviceHealth struct {
	since, until time.Time
	ids          [3]string
	n            int
}
type servicePool struct {
	mu    sync.Mutex
	state [serviceCount]serviceHealth
}

const servicePause = 2 * time.Minute

func (p *servicePool) record(index int, id string, ok, rateLimited, corroborated bool) {
	if p == nil || index < 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s := &p.state[index]
	now := time.Now()
	if now.Before(s.until) {
		return
	}
	if ok {
		*s = serviceHealth{}
		return
	}
	if rateLimited {
		*s = serviceHealth{until: now.Add(servicePause)}
		return
	}
	if !corroborated || id == "" {
		return
	}
	if now.Sub(s.since) >= servicePause || s.n == 0 {
		*s = serviceHealth{since: now}
	}
	for _, other := range s.ids[:s.n] {
		if id == other {
			return
		}
	}
	s.ids[s.n] = id
	s.n++
	if s.n == len(s.ids) {
		*s = serviceHealth{until: now.Add(servicePause)}
	}
}
func (p *servicePool) paused(index int) time.Duration {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return max(0, time.Until(p.state[index].until))
}

type servicePlan struct {
	pool   *servicePool
	used   [serviceCount]bool
	offset int
}

func (c *candidate) plan() servicePlan {
	// Spread reserve requests across services and rotate on later sweeps.
	offset := int(time.Now().Unix()/60) % serviceCount
	for i := 0; i < len(c.ID) && i < 8; i++ {
		offset = (offset*31 + int(c.ID[i])) % serviceCount
	}
	if c.recheck {
		offset += 3
	}
	return servicePlan{pool: c.probes, offset: offset}
}
func (p *servicePlan) take(i int) string {
	if i < 0 || p.used[i] || p.pool.paused(i) > 0 {
		return ""
	}
	p.used[i] = true
	return probeServices[i].url
}
func (p *servicePlan) reserve(kind serviceKind) string {
	var available [serviceCount]int
	count := 0
	for i := probeIndex(sampleMirror) + 1; i < serviceCount; i++ {
		if probeServices[i].kind == kind && !p.used[i] && p.pool.paused(i) == 0 {
			available[count] = i
			count++
		}
	}
	if count == 0 {
		return ""
	}
	i := available[p.offset%count]
	p.used[i] = true
	return probeServices[i].url
}
func (p *servicePlan) prefer(url string) string {
	i := probeIndex(url)
	if i < 0 {
		return ""
	}
	if target := p.take(i); target != "" {
		return target
	}
	if probeServices[i].kind == locationCheck {
		return p.reserve(locationCheck)
	}
	return p.reserve(textCheck)
}

func (c *candidate) recordServices() {
	// An unreachable VPN cannot supply evidence about an external service.
	reached := false
	for _, m := range c.services {
		if m == 1 {
			reached = true
			break
		}
	}
	for i, m := range c.services {
		if m == 0 {
			continue
		}
		c.probes.record(i, c.ID, m == 1, c.limited[i], reached && c.serviceFailure[i])
	}
}

// Do not blame an external service for failing to dial a proxy or
// negotiate the tunnel. Only count destination-side symptoms if another
// service could be reached through the very same proxy.
func serviceFailure(reason string) bool {
	stage, _, _ := strings.Cut(reason, " ")
	switch stage {
	case "", "TLS", "HTTPS", "запрос", "заголовки", "чтение", "сервис", "ответ":
		return true
	}
	return false
}

func (c *candidate) request(t context.Context, target string, n int64) probeReply {
	w := candidate{live: c.live}
	at := time.Now()
	b, r := w.check(t, target, n)
	return probeReply{url: target, body: b, reason: r, details: w.details, ms: time.Since(at).Milliseconds()}
}

// Quality is optional and can never turn a verified route into a failure.
// All three measurements must use the same provider and the same payload.
func (c *candidate) measureSpeed(ctx context.Context, eco bool, fetch probeRequest) {
	c.SpeedKbps, c.Stability = 0, 0
	plan := servicePlan{pool: c.probes}
	attempts := 0
	for i, s := range probeServices {
		if s.size == 0 || ctx.Err() != nil || c.services[i] > 1 || plan.take(i) == "" {
			continue
		}
		if eco && attempts > 0 {
			break
		}
		attempts++
		c.details += fmt.Sprintf(" | замер скорости · %s · 3 загрузки по %d Б", s.name, s.size)
		times := make([]int64, 0, 3)
		for len(times) < 3 && ctx.Err() == nil {
			budget := min(3*time.Second, max(1500*time.Millisecond, time.Duration(c.MS*2+500)*time.Millisecond))
			var t context.Context
			var cancel context.CancelFunc
			if c.Protocol == "tor" {
				t, cancel = context.WithTimeout(ctx, budget)
			} else {
				budget = max(budget, min(5500*time.Millisecond, time.Duration(c.MS+1000)*time.Millisecond))
				t, cancel = downloadContext(ctx, budget)
				c.details += fmt.Sprintf(" | до заголовков %d мс · чтение до 5000 мс", budget.Milliseconds())
			}
			c.details += fmt.Sprintf(" | загрузка %d/3", len(times)+1)
			reply := fetch(t, s.url, s.size)
			late := t.Err() != nil
			cancel()
			c.details += reply.details
			if ctx.Err() != nil {
				c.details += " | замер прерван · " + ctx.Err().Error()
				break
			}
			ok := !late && reply.reason == "" && s.validContent(reply.body)
			if late && !strings.Contains(reply.reason, "таймаут") {
				reply.reason = "таймаут"
			}
			if !ok {
				c.speedFailed[i]++
				c.probes.record(i, c.ID, false, reply.reason == "сервис проверки HTTP 429", serviceFailure(reply.reason))
				break
			}
			c.speedOK[i]++
			if c.Protocol != "tor" && s.size >= 16384 {
				c.bulkAt = time.Now()
			}
			times = append(times, max(int64(1), reply.ms))
		}
		if len(times) == 3 {
			c.probes.record(i, c.ID, true, false, false)
			sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
			c.SpeedKbps = s.size * 8 / times[1]
			c.Stability = 100 * times[0] / times[2]
			c.details += fmt.Sprintf(" | %d кбит/с · стабильность %d%%", c.SpeedKbps, c.Stability)
			return
		}
		c.details += fmt.Sprintf(" | полных загрузок %d/3", len(times))
		// Don't turn a single large pass into an unbounded series of downloads.
		if attempts >= 4 {
			break
		}
	}
	if ctx.Err() != nil {
		c.details += " | общий лимит или отмена · " + ctx.Err().Error()
	} else if attempts == 0 {
		c.details += " | нет доступной площадки для замера"
	} else if eco {
		c.details += " | экономия трафика · без дополнительных загрузок"
	}
	c.details += " | скорость не измерена"
}

// A country is optional for automatic selection. Run this only after
// admission and never send a user's address to a lookup API. The service
// must report the exit it sees through this same VPN.
func (cfg ProfileOptions) enrichLocation(ctx context.Context, c *candidate, fetch probeRequest) {
	if c.Country != "" || c.Protocol == "tor" || ctx.Err() != nil {
		return
	}
	plan := c.plan()
	for i, mark := range c.services {
		plan.used[i] = mark != 0
	}
	// Bound optional lookups even if every provider is blocked. Do not
	// repeat requests already made while verifying the connection.
	for attempt := 0; attempt < 2 && ctx.Err() == nil; attempt++ {
		target := plan.take(probeIndex(backupTraceURL))
		if target == "" {
			target = plan.take(probeIndex(whoURL))
		}
		if target == "" && c.IP == "" {
			target = plan.reserve(locationCheck)
		}
		if target == "" {
			return
		}
		i := probeIndex(target)
		t, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		v := fetch(t, target, 8192)
		late := t.Err() != nil
		cancel()
		c.details += " | уточнение страны" + v.details
		if ctx.Err() != nil {
			return
		}
		if late {
			v.reason = "HTTPS таймаут"
			v.body = ""
		}
		v.url = target
		c.services.note(v)
		ip, cc := probeServices[i].location(v.body)
		valid := v.reason == "" && ip != ""
		c.probes.record(i, c.ID, valid, v.reason == "сервис проверки HTTP 429", serviceFailure(v.reason))
		if !valid {
			continue
		}
		c.services[i] = 1
		if c.IP != "" && c.IP != ip {
			c.details += " | другой выходной IP · страна не перенесена"
			continue
		}
		if cc == "" {
			cc = cfg.lookupCountry(ip)
		}
		c.IP, c.Country = ip, cc
		if c.onVerified != nil && (cc != "" || cfg.Country == "") {
			c.onVerified(c.result)
		}
		return
	}
}
