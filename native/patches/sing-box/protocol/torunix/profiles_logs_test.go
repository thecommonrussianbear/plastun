package torunix

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestVPNLogRetention(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir()}}
	now := time.Date(2026, 12, 31, 3, 30, 0, 0, time.FixedZone("MSK", 3*3600))
	for name := range profileLogLimits {
		for _, suffix := range []string{"", ".1"} {
			path := g.path(name + suffix)
			data := "2026-12-30T12:29:59Z stale\n2026-12-30T12:30:00Z boundary\n2026-12-31T03:29:00+03:00 fresh\n"
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.WriteFile(g.path("settings.json"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	g.cleanLogs(now)
	for name := range profileLogLimits {
		for _, suffix := range []string{"", ".1"} {
			got, err := os.ReadFile(g.path(name + suffix))
			if err != nil || string(got) != "2026-12-30T12:30:00Z boundary\n2026-12-31T03:29:00+03:00 fresh\n" {
				t.Fatalf("mixed %s%s: %q %v", name, suffix, got, err)
			}
		}
	}
	g.cleanLogs(now.Add(12 * time.Hour))
	files, err := os.ReadDir(g.cfg.Dir)
	if err != nil || len(files) != 1 || files[0].Name() != "settings.json" {
		t.Fatalf("expired log or temporary file left behind: %v, %v", files, err)
	}
}

func TestVPNLogLegacyMidnight(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir()}}
	now := time.Date(2026, 12, 31, 3, 30, 0, 0, time.FixedZone("MSK", 3*3600))
	file := g.path("vpn-checks.log.1")
	if err := os.WriteFile(file, []byte("14:20:00 old\n23:55:04 before\n03:28:59 after\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(file, now, now); err != nil {
		t.Fatal(err)
	}
	g.cleanLogs(now)
	got, err := os.ReadFile(file)
	if err != nil || string(got) != "2026-12-30T23:55:04+03:00 before\n2026-12-31T03:28:59+03:00 after\n" {
		t.Fatal(string(got), err)
	}
	g.cleanLogs(now.Add(9 * time.Hour))
	got, err = os.ReadFile(file)
	if err != nil || string(got) != "2026-12-31T03:28:59+03:00 after\n" {
		t.Fatal(string(got), err)
	}
}

func TestVPNLogRotationAndConcurrentCleanup(t *testing.T) {
	g := &profiles{cfg: ProfileOptions{Dir: t.TempDir()}}
	now := time.Now()
	prefix := now.Format(time.RFC3339) + " "
	for name, limit := range profileLogLimits {
		for i := 0; i < 3; i++ {
			g.appendLog(name, prefix+strings.Repeat(string(rune('a'+i)), limit-len(prefix)-1))
		}
		for suffix, want := range map[string]byte{"": 'c', ".1": 'b'} {
			b, err := os.ReadFile(g.path(name + suffix))
			if err != nil || len(b) != limit || b[len(prefix)] != want {
				t.Fatalf("rotation %s%s: %d bytes, %v", name, suffix, len(b), err)
			}
		}
	}
	g.cleanLogs(now.Add(13 * time.Hour))
	g.appendLog("updates.log", now.Add(-13*time.Hour).Format(time.RFC3339)+" old")
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			other := &profiles{cfg: g.cfg}
			for j := 0; j < 25; j++ {
				other.appendLog("updates.log", fmt.Sprintf("%s%d/%d\n", prefix, i, j))
				if j%5 == 0 {
					other.cleanLogs(now)
				}
			}
		}()
	}
	wg.Wait()
	data, err := os.ReadFile(g.path("updates.log"))
	if err != nil || strings.Count(string(data), "\n") != 100 || strings.Contains(string(data), " old") {
		t.Fatalf("records lost during concurrent writes: %v %s", err, data)
	}
}
