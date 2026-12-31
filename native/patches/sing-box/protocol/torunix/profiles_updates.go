package torunix

import (
	"context"
	"fmt"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Only a list number crosses the log boundary. URLs, remarks, hostnames,
// credentials and response bodies must stay out of the shareable journal.
func listName(link string, index int) string {
	if n := slices.Index(feeds, link); n >= 0 {
		return fmt.Sprintf("Публичный список VPN №%d", n+1)
	}
	return fmt.Sprintf("Личная подписка №%d", index+1)
}

func (g *profiles) listNameByKey(key string) string {
	sources, _ := g.sources()
	for i, link := range sources {
		if idOf(link) == key {
			return listName(link, i)
		}
	}
	return "Список VPN"
}

func (g *profiles) logUpdate(line string) {
	g.appendLog("updates.log", time.Now().Format(time.RFC3339Nano)+" "+line)
}

func (g *profiles) fetchLists(ctx context.Context, sources []string, ready ...listResult) <-chan listResult {
	results := make(chan listResult, len(sources)+len(ready))
	for _, item := range ready {
		results <- item
	}
	if len(sources) == 0 {
		close(results)
		return results
	}
	start := time.Now()
	mode := "в режиме VPN"
	if g.cfg.Preview {
		mode = "до подключения"
	}
	g.logUpdate(fmt.Sprintf("Списки VPN · обновление %s · источников %d · напрямую по HTTPS · до 12 с на источник", mode, len(sources)))
	var wg sync.WaitGroup
	var loaded atomic.Int32
	for i, link := range sources {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := listName(link, i)
			began := time.Now()
			g.logUpdate(name + " · запрос")
			t, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()
			var modified time.Time
			public := slices.Contains(feeds, link) && !slices.Contains(g.cfg.Links, "sub+"+link)
			if public {
				modified = g.publicTimestamp(link, func(api string) string {
					body, _ := g.readList(t, api, name, runtime.GOOS, systemFeedDial)
					return body
				})
				if !freshCommit(modified, time.Now()) {
					reason := "дата файла GitHub не подтверждена"
					if !modified.IsZero() && time.Since(modified) > publicFeedAge {
						reason = "файл GitHub старше 24 часов · " + modified.UTC().Format(time.RFC3339)
						g.feedDates.Store(idOf(link), modified)
					}
					g.logUpdate(name + " · пропущен · " + reason)
					return
				}
				g.logUpdate(name + " · дата файла GitHub · " + modified.UTC().Format(time.RFC3339))
			}
			data, why := g.readList(t, link, name, runtime.GOOS, systemFeedDial)
			if ctx.Err() != nil {
				return
			}
			lines := g.decodeList(name, data, why, time.Since(began))
			if lines != nil {
				if public {
					if !freshCommit(modified, time.Now()) {
						return
					}
					g.feedDates.Store(idOf(link), modified)
				}
				g.offerFeed(link, lines, start)
				loaded.Add(1)
				results <- listResult{idOf(link), lines}
			}
		}()
	}
	go func() {
		wg.Wait()
		if ctx.Err() == nil {
			n := int(loaded.Load())
			g.logUpdate(fmt.Sprintf("Списки VPN · загрузка завершена за %d мс · принято %d из %d · ошибок %d", time.Since(start).Milliseconds(), n, len(sources), len(sources)-n))
		}
		close(results)
	}()
	return results
}

// why is a safe category or status code from readHTTPS, never err.Error().
func (g *profiles) decodeList(name, data, why string, elapsed time.Duration) []string {
	if why != "" {
		g.logUpdate(fmt.Sprintf("%s · сбой за %d мс · %s · список не заменён", name, elapsed.Milliseconds(), strings.TrimPrefix(why, "сервис проверки ")))
		return nil
	}
	info := fmt.Sprintf("%s · HTTP 200 · %d байт · %d мс", name, len(data), elapsed.Milliseconds())
	body := strings.TrimSpace(data)
	if body == "" {
		g.logUpdate(info + " · пустой ответ · список не заменён")
		return nil
	}
	encoding := "текст"
	if !strings.Contains(body, "://") {
		encoding = "Base64"
		body = decode64(body)
		if body == "" {
			g.logUpdate(info + " · формат не распознан · список не заменён")
			return nil
		}
	}
	lines := strings.Split(body, "\n")
	info += fmt.Sprintf(" · %s · строк %d", encoding, len(lines))
	kept := lines[:0]
	valid := false
	for _, line := range lines {
		if len(line) > 16384 || !vpnLink(canonical(line)) {
			continue
		}
		if !valid {
			_, parsed := parseServer(line)
			valid = parsed != nil
		}
		kept = append(kept, line)
	}
	if valid {
		g.logUpdate(info)
		return kept
	}
	g.logUpdate(info + " · нет подходящих записей · список не заменён")
	return nil
}

func (g *profiles) applyList(item listResult) {
	status := "список загружен"
	if last, ok := g.cache[item.key]; ok {
		status = "список изменился"
		if slices.Equal(last, item.lines) {
			status = "без изменений"
		}
	}
	g.cache[item.key] = item.lines
	g.logUpdate(g.listNameByKey(item.key) + " · " + status)
}

// Collected in the existing parser, so diagnostics do not require a second
// parse of a large list. A duplicate also includes a match in an earlier list.
type mergeStats struct {
	parsed, filtered, duplicates, blocked int
	protocols                             map[string]int
}

func (g *profiles) logMerge(name string, stats mergeStats, total, kept int) {
	g.logUpdate(fmt.Sprintf("%s · разобрано %d из %d · пропущено %d · не подходят по типу %d · дубликатов %d · заблокировано %d · в общем списке от источника %d", name, stats.parsed, total, total-stats.parsed, stats.filtered, stats.duplicates, stats.blocked, kept))
	if kept > 0 {
		var protocols []string
		for kind, n := range stats.protocols {
			protocols = append(protocols, fmt.Sprintf("%s %d", kind, n))
		}
		sort.Strings(protocols)
		g.logUpdate(name + " · протоколы · " + strings.Join(protocols, " · "))
	}
}

// Aggregate by attempt, not by distinct server. The final counters in
// progress.json count each server once, even when its second try succeeded.
type probeIssues [2]map[string]int

func (issues *probeIssues) note(c *candidate, paused bool) {
	stage := 0
	if c.recheck {
		stage = 1
	}
	if issues[stage] == nil {
		issues[stage] = make(map[string]int)
	}
	why := c.problem
	switch why {
	case "таймаут без подтверждения", "частичный доступ", "проверка не завершена",
		"три отказа туннеля", "DNS", "некорректная конфигурация", "нет подтверждения Tor":
	default:
		why = "другая ошибка"
	}
	if paused {
		why = "пауза после обрыва"
	}
	issues[stage][why]++
}

func (g *profiles) logIssues(pass int, issues probeIssues) {
	for i, counts := range issues {
		if len(counts) == 0 {
			continue
		}
		var reasons []string
		for cause, n := range counts {
			reasons = append(reasons, fmt.Sprintf("%s — %d", cause, n))
		}
		sort.Strings(reasons)
		stage := [2]string{"первая проверка", "повторная проверка"}[i]
		g.logUpdate(fmt.Sprintf("VPN · обход %d · %s · %s", pass, stage, strings.Join(reasons, " · ")))
	}
}

// The URL and response stay on the worker. One byte per service is sufficient
// to tell a failing test service from failures across all destinations.
type probeMarks [serviceCount]byte

var timedStages = [...]string{"TCP", "туннель", "TLS", "запрос", "заголовки", "чтение", "DNS"}

const timedMark = 6

type serviceStats struct {
	routes               map[string]*routeStats
	speedOK, speedFailed [serviceCount]int
	services             [serviceCount][5]int
	stages               [len(timedStages) + 1]int
}

func (m *probeMarks) note(reply probeReply) int {
	index := probeIndex(reply.url)
	if index < 0 {
		return -1
	}
	switch {
	case strings.Contains(reply.reason, "таймаут"):
		stage, _, _ := strings.Cut(reply.reason, " ")
		code := slices.Index(timedStages[:], stage)
		if code < 0 {
			code = len(timedStages)
		}
		m[index] = byte(timedMark + code)
	case strings.Contains(reply.reason, "EOF") || strings.Contains(reply.reason, "сброс соединения"):
		m[index] = 3
	case reply.reason != "":
		m[index] = 4
	default:
		// Upgraded to success only after the verifier validates the body.
		m[index] = 5
	}
	return index
}

func (s *serviceStats) add(c *candidate) {
	for i, mark := range c.services {
		s.speedOK[i] += int(c.speedOK[i])
		s.speedFailed[i] += int(c.speedFailed[i])
		if mark >= timedMark {
			s.stages[mark-timedMark]++
			mark = 2
		}
		if mark != 0 {
			s.services[i][mark-1]++
		}
	}
}
func (g *profiles) logServices(pass int, stats serviceStats) {
	var names []string
	for name := range stats.routes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		r := stats.routes[name]
		g.logUpdate(fmt.Sprintf("VPN · обход %d · %s · попыток %d · из них повторов %d · успешных %d · таймаутов TCP %d · установки туннеля %d · TLS %d", pass, name, r.total, r.retries, r.ok, r.tcp, r.tunnel, r.tls))
		if r.total-r.retries >= 8 && r.ok == 0 && r.tunnel >= 8 {
			g.logUpdate("VPN · " + name + " · TCP отвечает, установка туннеля зависает · возможны ограничения сети или неверные параметры серверов")
		}
	}
	var parts []string
	for i, n := range stats.stages {
		if n == 0 {
			continue
		}
		label := "этап неизвестен"
		if i < len(timedStages) {
			label = timedStages[i]
		}
		parts = append(parts, fmt.Sprintf("%s %d", label, n))
	}
	if len(parts) > 0 {
		g.logUpdate(fmt.Sprintf("VPN · обход %d · таймауты запросов по этапам · %s", pass, strings.Join(parts, " · ")))
	}
	for i, row := range stats.services {
		if row == [5]int{} && stats.speedOK[i]+stats.speedFailed[i] == 0 {
			continue
		}
		var state string
		if d := g.probes.paused(i); d > 0 {
			state = fmt.Sprintf(" · временно исключён, осталось %d с", int(d.Seconds())+1)
		}
		if stats.speedOK[i]+stats.speedFailed[i] > 0 {
			state += fmt.Sprintf(" · замер скорости · загрузок %d · сбоев %d", stats.speedOK[i], stats.speedFailed[i])
		}
		g.logUpdate(fmt.Sprintf("VPN · обход %d · %s · ответ принят %d · таймаутов %d · обрывов %d · других ошибок %d · неверных ответов %d", pass, probeServices[i].name, row[0], row[1], row[2], row[3], row[4]) + " · " + probeHost(i) + state)
	}
}

func probeHost(index int) string {
	address := probeServices[index].url
	host, _, _ := strings.Cut(strings.TrimPrefix(address, "https://"), "/")
	host, _, _ = strings.Cut(host, "?")
	return host
}

type routeStats struct{ total, retries, ok, tcp, tunnel, tls int }

func (s *serviceStats) trackRoute(c *candidate, ok bool) {
	if c.Protocol == "tor" {
		return
	}
	if s.routes == nil {
		s.routes = map[string]*routeStats{}
	}
	key := c.Protocol + "/" + c.transportLabel()
	r := s.routes[key]
	if r == nil {
		r = &routeStats{}
		s.routes[key] = r
	}
	r.total++
	if c.recheck {
		r.retries++
	}
	if ok {
		r.ok++
		return
	}
	var stage byte
	for _, mark := range c.services {
		if mark >= timedMark && mark <= timedMark+2 && mark > stage {
			stage = mark
		}
	}
	switch stage {
	case timedMark:
		r.tcp++
	case timedMark + 1:
		r.tunnel++
	case timedMark + 2:
		r.tls++
	}
}
