package torunix

import (
	"context"
	"strings"
	"time"
)

type probeReply struct {
	url, body, reason, details string
	ms                         int64
}
type probeRequest func(context.Context, string, int64) probeReply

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
	c.details += " | лимит=" + budget.String()
	hits, hard, timeouts := 0, 0, 0
	var ip, cc string
	var ms int64
	content := false
	round := func(urls ...string) {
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
				if t.Err() != nil {
					v.reason = "таймаут"
					v.body = ""
				}
				out <- v
			}()
		}
		for range urls {
			v := <-out
			serviceIndex := c.services.note(v)
			c.details += v.details
			if v.reason != "" {
				if strings.Contains(v.reason, "таймаут") {
					timeouts++
				}
				switch v.reason {
				case "туннель отказ в соединении", "туннель авторизация", "туннель EOF", "туннель сброс соединения":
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
		}
	}
	// Try two different origins first on the retry. Two timeouts at the
	// original services must not repeatedly suppress all alternatives.
	if c.recheck {
		round(backupTraceURL, sampleURL)
		if hits < 2 && ctx.Err() == nil && timeouts < 2 {
			if hard == 2 {
				round(connectivityURL)
			} else {
				round(connectivityURL, sampleMirror)
			}
		}
		if hits == 1 && content && ctx.Err() == nil {
			round(traceURL)
		}
	} else {
		round(connectivityURL, traceURL)
		if hits < 2 && ctx.Err() == nil && timeouts < 2 {
			round(backupTraceURL)
		}
		if hits > 0 && (hits < 2 || !content) && ctx.Err() == nil {
			round(sampleURL)
			if (hits < 2 || !content) && ctx.Err() == nil {
				round(sampleMirror)
			}
		}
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
		cc = cfg.lookupCountry(ip)
	}
	c.IP, c.Country, c.MS, c.Score = ip, cc, ms, ms
	return true
}
