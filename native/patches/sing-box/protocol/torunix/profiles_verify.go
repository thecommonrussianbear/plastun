package torunix

import (
	"context"
	"fmt"
	"strings"
	"time"
)

type probeReply struct {
	url, body, reason, details string
	ms                         int64
}
type probeRequest func(context.Context, string, int64) probeReply

const probeSatisfied = "отменено · достаточно ответов"

func probeIndex(target string) int {
	switch target {
	case connectivityURL:
		return 0
	case traceURL:
		return 1
	case backupTraceURL:
		return 2
	case sampleURL:
		return 3
	case sampleMirror:
		return 4
	}
	return -1
}

func probeLabel(target string) string {
	if index := probeIndex(target); index >= 0 {
		// Only the five built-in HTTPS checks can reach this branch.
		purpose := [...]string{"проверка текста", "выходной IP", "выходной IP и страна", "контрольная загрузка", "зеркало загрузки"}
		return target + " · " + purpose[index] + " · " + probeNames[index]
	}
	return "HTTPS"
}

func probeBudget(previous int64, congested bool) time.Duration {
	budget := min(int64(5500), max(int64(3000), previous*2+1000))
	if congested {
		budget = max(budget, 4500)
	}
	return time.Duration(budget) * time.Millisecond
}

// Require valid replies from two services, including a content check.
func (cfg ProfileOptions) verifyVPN(ctx context.Context, c *candidate, fetch probeRequest) bool {
	c.services = probeMarks{}
	budget := probeBudget(max(c.previousMS, c.MS), c.congested || c.recheck)
	c.details += " | лимит раунда=" + budget.String()
	hits, hard, timeouts := 0, 0, 0
	var ip, cc string
	var ms int64
	content := false
	roundNumber := 0
	round := func(urls ...string) {
		roundNumber++
		c.details += fmt.Sprintf(" | раунд %d · запросов %d", roundNumber, len(urls))
		t, cancel := context.WithTimeout(ctx, budget)
		defer cancel()
		out := make(chan probeReply, len(urls))
		for _, url := range urls {
			go func() {
				n := int64(8192)
				if url == sampleURL || url == sampleMirror {
					n = 57609
				}
				v := fetch(t, url, n)
				v.url = url
				if err := t.Err(); err != nil {
					// Discard late data, but keep the transport's timeout stage.
					// A late EOF must not be counted as a definitive refusal.
					if err == context.Canceled && ctx.Err() == nil {
						v.reason = probeSatisfied
					} else if !strings.Contains(v.reason, "таймаут") {
						v.reason = "таймаут"
					}
					if v.reason == probeSatisfied || v.reason == "таймаут" {
						v.details = fmt.Sprintf(" | %s=%s/%dмс", probeLabel(url), v.reason, v.ms)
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
			if v.reason != "" {
				if strings.Contains(v.reason, "таймаут") {
					timeouts++
				}
				if hardProbeFailure(v.reason) {
					hard++
				}
				continue
			}
			switch v.url {
			case connectivityURL:
				if strings.TrimSpace(v.body) != "success" {
					continue
				}
				content = true
			case sampleURL, sampleMirror:
				if len(v.body) != 57609 {
					continue
				}
				content = true
			default:
				addr, code := traceResult(v.body)
				if addr == "" {
					continue
				}
				if ip == "" || cc == "" && code != "" {
					ip, cc = addr, code
				}
			}
			if serviceIndex >= 0 {
				c.services[serviceIndex] = 1
			}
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
	round(primaryContent, primaryIP)
	if ctx.Err() == nil && timeouts < 2 && hits < 2 {
		switch {
		case hits == 1 && !content:
			// An IP is already known. Waiting for a second IP can consume
			// the entire remaining budget without ever checking content.
			round(alternateContent, sampleMirror)
		case hits == 1:
			// Either an IP or independent content can complete this check.
			round(alternateIP, alternateContent)
			if hits == 1 && ctx.Err() == nil {
				round(sampleMirror)
			}
		case c.recheck:
			if hard == 2 {
				round(connectivityURL)
			} else {
				round(connectivityURL, sampleMirror)
			}
			if hits == 1 && ctx.Err() == nil {
				round(traceURL)
			}
		default:
			round(backupTraceURL)
			if hits == 1 && ctx.Err() == nil {
				round(sampleURL, sampleMirror)
			}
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
	c.slow = timeouts >= 2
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
