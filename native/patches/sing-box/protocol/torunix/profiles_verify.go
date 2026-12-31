package torunix

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

type probeReply struct {
	url, body, reason, details string
	ms                         int64
}
type probeRequest func(context.Context, string, int64) probeReply

const probeSatisfied = "отменено · достаточно ответов"

func probeBudget(previous int64, congested bool) time.Duration {
	budget := min(int64(5500), max(int64(3000), previous*2+1000))
	if congested {
		budget = max(budget, 4500)
	}
	return time.Duration(budget) * time.Millisecond
}

// Bundled profiles also appear in downloaded lists. Use the same timing
// regardless of which source happened to finish first.
func (cfg ProfileOptions) extendedProbe(c *candidate) bool {
	return c.Protocol != "tor" && (cfg.Strategy == "private" || cfg.Mode == "manual" ||
		c.Source == "starter" || slices.Contains(c.origins, "starter") || c.retryPartial)
}

// Require valid replies from two services, including a content check.
func (cfg ProfileOptions) verifyVPN(ctx context.Context, c *candidate, fetch probeRequest) bool {
	c.services = probeMarks{}
	c.limited, c.serviceFailure = [serviceCount]bool{}, [serviceCount]bool{}
	c.onlyEOF = false
	c.uncertain, c.confirmed, c.slow, c.problem = false, false, false, ""
	plan := c.plan()
	defer func() {
		if ctx.Err() != context.Canceled {
			c.recordServices()
		}
	}()
	eof, earlyTimeouts := 0, 0
	budget := probeBudget(max(c.previousMS, c.MS), c.congested || c.recheck)
	if cfg.extendedProbe(c) && !c.recheck {
		// A small, explicitly selected pool can afford to wait for HTTPS
		// after a slow handshake. The outer profile deadline still applies.
		budget = 7 * time.Second
	} else if c.recheck && c.retryPartial {
		// Start with a fresh quorum, including a different pair of origins.
		budget = 7 * time.Second
		c.details += " | повтор после частичного ответа HTTPS"
	} else if c.recheck && c.retryHandshake {
		budget = 7 * time.Second
		c.details += " | повтор после таймаута установки туннеля или TLS"
	}
	coldReality := !c.recheck && c.MS == 0 && (c.Source == "starter" || slices.Contains(c.origins, "starter")) && c.realityEndpoint().host != ""
	if coldReality {
		c.details += " | первый раунд Reality до 12s"
	} else {
		c.details += " | лимит раунда=" + budget.String()
	}
	hits, hard, timeouts := 0, 0, 0
	var ip, cc string
	var ms int64
	content := false
	roundNumber := 0
	round := func(urls ...string) {
		active := urls[:0]
		for _, target := range urls {
			if target != "" {
				active = append(active, target)
			}
		}
		urls = active
		if len(urls) == 0 || ctx.Err() != nil {
			return
		}
		roundNumber++
		c.details += fmt.Sprintf(" | раунд %d · запросов %d", roundNumber, len(urls))
		// With one valid reply, leave time for a different origin if both
		// complementary requests stall. Never extend the profile deadline.
		limit := budget
		// A cold starter Reality handshake and HTTPS can take nearly ten seconds.
		// Leave live health checks and ordinary feed candidates on their normal deadlines.
		if roundNumber == 1 && coldReality {
			limit = 12 * time.Second
		}
		if deadline, ok := ctx.Deadline(); ok && roundNumber > 1 && hits < 2 {
			limit = min(limit, max(time.Second, time.Until(deadline)/2))
		}
		c.details += fmt.Sprintf(" · бюджет раунда %d мс", limit.Milliseconds())
		grace := cfg.AssistTLS && c.Protocol != "tor" && roundNumber == 1 && !c.recheck
		maxWait := limit
		if grace {
			maxWait += 3 * time.Second
			c.details += " · резерв на установку соединения до 3000 мс"
		}
		t, cancel := context.WithTimeout(ctx, maxWait)
		defer cancel()
		out := make(chan probeReply, len(urls))
		for _, url := range urls {
			go func() {
				n := int64(8192)
				if size := probeServices[probeIndex(url)].size; size > 0 {
					n = size
				}
				request := t
				if grace {
					var stop func()
					request, stop = handshakeBudget(t, limit)
					if c.Protocol == "shadowsocks" {
						request = context.WithValue(request, slowDialKey{}, limit/2)
					}
					defer stop()
				}
				v := fetch(request, url, n)
				v.url = url
				if err := context.Cause(request); err != nil {
					// Discard late data, but keep the transport's timeout stage.
					// A late EOF must not be counted as a definitive refusal.
					if err == context.Canceled && ctx.Err() == nil {
						v.reason = probeSatisfied
					} else if !strings.Contains(v.reason, "таймаут") {
						v.reason = "таймаут"
					}
					if v.reason == probeSatisfied || v.reason == "таймаут" {
						v.details += fmt.Sprintf(" | %s=%s/%dмс", probeLabel(url), v.reason, v.ms)
					}
					v.body = ""
				}
				out <- v
			}()
		}
		for i := range urls {
			v := <-out
			c.details += v.details
			if v.reason == probeSatisfied {
				// Drain the cancelled sibling before the outbound can close.
				// It was no longer needed and is not a failed service.
				continue
			}
			serviceIndex := c.services.note(v)
			if serviceIndex < 0 {
				continue
			}
			c.serviceFailure[serviceIndex] = serviceFailure(v.reason)
			c.limited[serviceIndex] = v.reason == "сервис проверки HTTP 429"
			if v.reason != "" {
				if strings.Contains(v.reason, "таймаут") {
					timeouts++
					if !serviceFailure(v.reason) {
						earlyTimeouts++
					}
				}
				if hardProbeFailure(v.reason) {
					hard++
					if strings.HasSuffix(v.reason, " EOF") {
						eof++
					}
				}
				continue
			}
			service := probeServices[serviceIndex]
			switch service.kind {
			case textCheck, sampleCheck:
				if !service.validContent(v.body) {
					continue
				}
				content = true
			case locationCheck:
				addr, code := service.location(v.body)
				if addr == "" {
					continue
				}
				if ip == "" || cc == "" && code != "" {
					ip, cc = addr, code
				}
			default:
				continue
			}
			c.services[serviceIndex] = 1
			hits++
			ms = max(ms, v.ms, 1)
			if hits >= 2 && content && i+1 < len(urls) {
				// The route is verified. Allow a short grace period for a
				// pending IP response, never another full timeout.
				deadline, _ := t.Deadline()
				grace := time.Until(deadline) - 100*time.Millisecond
				if cfg.Country == "" {
					grace = min(grace, 250*time.Millisecond)
				}
				// A fixed country needs a verified IP to be eligible.
				if ip == "" && grace > 0 {
					timer := time.AfterFunc(grace, cancel)
					defer timer.Stop()
				} else {
					cancel()
				}
			}
		}
	}
	// Try two different origins first on the retry. Two timeouts at the
	// original services must not repeatedly suppress all alternatives.
	primaryIP, primaryContent := traceURL, connectivityURL
	alternateIP, alternateContent := backupTraceURL, sampleURL
	if c.recheck {
		primaryIP, alternateIP = alternateIP, primaryIP
		primaryContent, alternateContent = alternateContent, primaryContent
	}
	// A service can be used at most once per verification. A paused
	// primary is replaced with a different provider of the same kind.
	try := func(targets ...string) {
		for i, u := range targets {
			targets[i] = plan.prefer(u)
			if targets[i] != u {
				if delay := plan.pool.paused(probeIndex(u)); delay > 0 {
					c.details += fmt.Sprintf(" | %s · сервис на паузе ещё %d с", probeLabel(u), int(delay.Seconds())+1)
				} else {
					c.details += " | " + probeLabel(u) + " · уже опрошен"
				}
				if targets[i] == "" {
					c.details += " · нет доступной замены"
				}
			}
		}
		round(targets...)
	}
	try(primaryContent, primaryIP)
	if ctx.Err() == nil && timeouts < 2 && hits < 2 {
		switch {
		case hits == 1 && !content:
			try(alternateContent, sampleMirror)
		case hits == 1:
			try(alternateIP, alternateContent)
			if hits == 1 && timeouts < 2 {
				try(sampleMirror)
			}
		case c.recheck:
			if hard == 2 {
				try(connectivityURL)
			} else {
				try(connectivityURL, sampleMirror)
			}
			if hits == 1 {
				try(traceURL)
			}
		default:
			try(backupTraceURL)
			if hits == 1 {
				try(sampleURL, sampleMirror)
			}
		}
	}
	// Destination outages must not stop the search after one pair of
	// timeouts. Don't fan out if the VPN server itself could not be reached.
	// One valid reply proves this server can carry HTTPS. In that
	// case a silent sibling must not prevent the final independent check.
	usedReserve := ctx.Err() == nil && (hits == 1 || hits == 0 && earlyTimeouts < 2 && hard < 3)
	if usedReserve {
		c.details += " | резервные сервисы"
		first := plan.reserve(textCheck)
		if hits == 1 && content {
			round(first, plan.reserve(locationCheck))
		} else {
			round(first, plan.reserve(textCheck))
		}
		if hits == 1 && content && ctx.Err() == nil {
			round(plan.reserve(locationCheck))
		}
	}
	if hits < 2 {
		switch {
		case ctx.Err() != nil:
			c.details += " | проверка остановлена · " + ctx.Err().Error()
		case usedReserve:
			c.details += " | резервные сервисы проверены · недостаточно независимых ответов"
		case earlyTimeouts >= 2:
			c.details += " | резервные сайты пропущены · два таймаута до TLS к сервису"
		case hard >= 3:
			c.details += " | резервные сайты пропущены · три явных отказа до HTTPS"
		default:
			c.details += " | недостаточно независимых ответов за доступные раунды"
		}
	}
	c.details += fmt.Sprintf(" | подтверждений HTTPS=%d/2", min(hits, 2))
	if content {
		c.details += " · содержимое проверено"
	} else {
		c.details += " · нет подтверждения содержимого"
	}
	if hits == 0 && timeouts >= 2 {
		c.details += fmt.Sprintf(" | таймаутов %d · раунд завершён", timeouts)
	}
	c.slow = timeouts >= 2 && hits < 2
	if ctx.Err() != nil || hits < 2 || !content {
		c.uncertain = true
		c.problem = "проверка не завершена"
		if hits > 0 {
			c.problem = "частичный доступ"
		} else if timeouts > 0 {
			c.problem = "таймаут без подтверждения"
		}
		if ctx.Err() == nil && hits == 0 && hard == 3 {
			c.uncertain = false
			c.confirmed = true
			c.onlyEOF = eof == 3
			c.problem = "три отказа туннеля"
		}
		return false
	}
	if ip != "" && cc == "" {
		at := time.Now()
		cc = cfg.lookupCountry(ip)
		status := cc
		if status == "" {
			status = "страна не найдена"
		}
		c.details += fmt.Sprintf(" | локальная GeoIP · %s/%d мс", status, time.Since(at).Milliseconds())
	} else if ip == "" {
		c.details += " | страна не определена · нет подтверждённого IP"
	}
	c.IP, c.Country, c.MS, c.Score = ip, cc, ms, ms
	return true
}

// Each origin has its own handshake clock. A responsive sibling cannot
// extend a stalled TCP dial. The enclosing round still bounds the body.
type handshakeTimerKey struct{}
type slowDialKey struct{}

// Leave time for the destination TLS handshake when proxy setup used
// half the budget. The outer round still caps total time at limit + 3s.
func proxyReady(ctx context.Context, elapsed time.Duration) {
	if threshold, ok := ctx.Value(slowDialKey{}).(time.Duration); ok && elapsed >= threshold {
		handshakeReady(ctx)
	}
}

func handshakeBudget(parent context.Context, limit time.Duration) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(parent)
	timer := time.AfterFunc(limit, func() { cancel(context.DeadlineExceeded) })
	return context.WithValue(ctx, handshakeTimerKey{}, timer), func() { timer.Stop(); cancel(nil) }
}
func handshakeReady(ctx context.Context) {
	if timer, ok := ctx.Value(handshakeTimerKey{}).(*time.Timer); ok {
		timer.Stop()
	}
}
