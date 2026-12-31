package torunix

import (
	"bytes"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Preview and active instances can share a directory. Serialize rotation,
// pruning and append without holding the route selection mutex.
var profileLogMu sync.Mutex

var profileLogLimits = map[string]int{
	"switches.log":   64 << 10,
	"updates.log":    256 << 10,
	"vpn-checks.log": 128 << 10,
}

func (g *profiles) appendLog(name, line string) {
	limit := profileLogLimits[name]
	line = strings.TrimRight(line, "\r\n")
	if g.cfg.Dir == "" || line == "" || len(line)+1 > limit {
		return
	}
	path := g.path(name)
	profileLogMu.Lock()
	defer profileLogMu.Unlock()
	if st, err := os.Lstat(path); err == nil {
		if !st.Mode().IsRegular() {
			return
		}
		if st.Size()+int64(len(line))+1 > int64(limit) {
			if os.Rename(path, path+".1") != nil {
				return
			}
		}
	} else if !os.IsNotExist(err) {
		return
	}
	if f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600); err == nil {
		f.WriteString(line + "\n")
		f.Close()
	}
}

func (g *profiles) cleanLogs(now time.Time) {
	if g.cfg.Dir == "" {
		return
	}
	for name, limit := range profileLogLimits {
		for _, suffix := range []string{"", ".1"} {
			pruneProfileLog(g.path(name+suffix), limit, now)
		}
	}
}

// Older VPN diagnostics stored only the clock time. Walk backwards from the
// last write to reconstruct midnight crossings and date retained lines once.
func profileLogStamp(line string, anchor time.Time) (time.Time, string) {
	first, rest, _ := strings.Cut(line, " ")
	if at, err := time.Parse(time.RFC3339, first); err == nil {
		return at, line
	}
	if clock, err := time.Parse("15:04:05", first); err == nil {
		y, m, d := anchor.Date()
		h, min, sec := clock.Clock()
		at := time.Date(y, m, d, h, min, sec, 0, anchor.Location())
		if at.After(anchor) {
			at = at.AddDate(0, 0, -1)
		}
		return at, at.Format(time.RFC3339) + " " + rest
	}
	// An undated record must not gain another 12 hours on every rewrite.
	return anchor, anchor.Format(time.RFC3339) + " " + line
}

func pruneProfileLog(path string, limit int, now time.Time) {
	profileLogMu.Lock()
	defer profileLogMu.Unlock()
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	// Read at most one generation, even if an older build left a larger log.
	start := max(0, st.Size()-int64(limit))
	data := make([]byte, st.Size()-start)
	_, err = f.ReadAt(data, start)
	f.Close()
	if err != nil {
		return
	}
	if start != 0 {
		_, data, _ = bytes.Cut(data, []byte("\n"))
	}
	cutoff := now.Add(-12 * time.Hour).Truncate(time.Second)
	anchor := st.ModTime().In(now.Location())
	if anchor.After(now) {
		anchor = now
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	size := 0
	for i := len(lines) - 1; i >= 0; i-- {
		if lines[i] == "" {
			continue
		}
		anchor, lines[i] = profileLogStamp(lines[i], anchor)
		if anchor.Before(cutoff) || size+len(lines[i])+1 > limit {
			lines[i] = ""
			continue
		}
		size += len(lines[i]) + 1
	}
	var kept bytes.Buffer
	kept.Grow(size)
	for _, line := range lines {
		if line != "" {
			kept.WriteString(line)
			kept.WriteByte('\n')
		}
	}
	if start == 0 && size > 0 && bytes.Equal(kept.Bytes(), data) {
		return
	}
	// A different process may also have appended or rotated the file.
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(st, current) || st.Size() != current.Size() || !st.ModTime().Equal(current.ModTime()) {
		return
	}
	if size == 0 {
		os.Remove(path)
		return
	}
	atomicWrite(path, func(w io.Writer) error {
		_, err := w.Write(kept.Bytes())
		return err
	})
}
