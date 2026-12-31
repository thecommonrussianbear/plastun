package torunix

import (
	"slices"
	"sort"
	"time"
)

// A second attempt belongs to the same sweep. Keep only the immutable link
// metadata, never reuse a closed outbound or a previously resolved DNS address.
type recheckEntry struct {
	at       time.Time
	original *candidate
}

type recheckQueue []recheckEntry

func (q *recheckQueue) add(c *candidate, until time.Time, eco bool) {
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
}

func (q *recheckQueue) take() *candidate {
	entry := (*q)[0]
	(*q)[0] = recheckEntry{}
	*q = (*q)[1:]
	c := entry.original
	_, options := parseServer(c.raw)
	return &candidate{
		result: result{ID: c.ID, Protocol: c.Protocol, Source: c.Source},
		raw:    c.raw, options: options, private: c.private, manual: c.manual,
		origins: c.origins, recheck: true,
	}
}
