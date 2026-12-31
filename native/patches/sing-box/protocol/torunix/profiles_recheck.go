package torunix

import (
	"net/netip"
	"slices"
	"sort"
	"time"
)

// A second attempt belongs to the same sweep. Keep only the immutable link
// metadata. Resolve again and prefer a different public address on retry.
type recheckEntry struct {
	at       time.Time
	original *candidate
}

type recheckQueue []recheckEntry

func (q *recheckQueue) add(c *candidate, until time.Time, eco bool) time.Time {
	delay := 5 * time.Second
	if eco {
		delay = 15 * time.Second
	}
	due := time.Now().Add(delay)
	if until.After(due) {
		due = until
	}
	i := sort.Search(len(*q), func(i int) bool { return (*q)[i].at.After(due) })
	*q = slices.Insert(*q, i, recheckEntry{due, c})
	return due
}

func (q *recheckQueue) take() *candidate {
	entry := (*q)[0]
	(*q)[0] = recheckEntry{}
	*q = (*q)[1:]
	c := entry.original
	_, options := parseServer(c.raw)
	var previous netip.Addr
	if host, ok := options["server"].(string); ok && (!c.private || c.Source == "subscription") {
		if _, err := netip.ParseAddr(host); err != nil {
			pinned, _ := c.options["server"].(string)
			previous, _ = netip.ParseAddr(pinned)
		}
	}
	return &candidate{
		result: result{ID: c.ID, Protocol: c.Protocol, Source: c.Source},
		raw:    c.raw, options: options, private: c.private, manual: c.manual,
		origins: c.origins, recheck: true, previousAddr: previous, retryHandshake: c.services.handshakeTimeout(),
	}
}

func (m probeMarks) handshakeTimeout() bool {
	for _, mark := range m {
		if mark == timedMark+1 {
			return true
		}
	}
	return false
}
