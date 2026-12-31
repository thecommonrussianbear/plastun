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
	recovery bool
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
	*q = slices.Insert(*q, i, recheckEntry{at: due, original: c})
	return due
}

func (q *recheckQueue) addRecovery(c *candidate, until time.Time, eco bool) {
	due := q.add(c, until, eco)
	i := sort.Search(len(*q), func(i int) bool { return (*q)[i].at.After(due) })
	(*q)[i-1].recovery = true
}

// A request sent through authenticated TLS is worth retrying, but
// only validated responses count towards the new probe's quorum.
func (m probeMarks) retryPriority() int {
	if slices.Contains(m[:], 1) {
		return 2
	}
	for _, mark := range m {
		if mark == timedMark+4 || mark == timedMark+5 {
			return 1
		}
	}
	return 0
}

func (q *recheckQueue) take() *candidate {
	// A reachable server with one validated response should not wait
	// behind hundreds of silent servers. Respect every retry deadline.
	index := 0
	now := time.Now()
	for i, item := range *q {
		if item.at.After(now) {
			break
		}
		if item.recovery {
			index = i
			break
		}
		if item.original.services.retryPriority() > (*q)[index].original.services.retryPriority() {
			index = i
		}
	}
	entry := (*q)[index]
	if index == 0 {
		(*q)[0] = recheckEntry{}
		*q = (*q)[1:]
	} else {
		*q = slices.Delete(*q, index, index+1)
	}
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
		retryPartial: slices.Contains(c.services[:], 1),
	}
}

func (m probeMarks) handshakeTimeout() bool {
	for _, mark := range m {
		if mark == timedMark+1 || mark == timedMark+2 {
			return true
		}
	}
	return false
}

func (c *candidate) publicCandidate() bool {
	if c.private || c.manual || c.Protocol == "tor" {
		return false
	}
	switch c.Source {
	case "personal", "import", "subscription", "Tor", "":
		return false
	}
	return true
}
