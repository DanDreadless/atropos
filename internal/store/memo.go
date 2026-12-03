package store

import (
	"fmt"
	"sync"
)

// The counts and histogram for a search are worked out again each time the
// timeline is drawn, and a word search over millions of events takes
// seconds. They are kept here, each under the search that gave it and a
// fingerprint of the case: the newest row of every table a count can depend
// on. Those tables only grow, and current_runs changes only when a run
// begins (a new row in runs), so a fingerprint that has not moved means the
// answer has not either; any new event, run, note, group, exclusion or host
// moves it, and an answer kept under the old one is never served again.
type memo struct {
	mu   sync.Mutex
	fp   string
	vals map[string]any
}

// memoMax bounds how many answers are kept for one fingerprint.
const memoMax = 256

func (s *Store) fingerprint() (string, error) {
	var a [9]int64
	err := s.r.QueryRow(`SELECT
		(SELECT coalesce(max(id), 0) FROM events),
		(SELECT coalesce(max(id), 0) FROM runs),
		(SELECT coalesce(max(run_id), 0) FROM run_results),
		(SELECT coalesce(max(id), 0) FROM evidence),
		(SELECT coalesce(max(id), 0) FROM annotations),
		(SELECT coalesce(max(id), 0) FROM groups),
		(SELECT coalesce(max(id), 0) FROM exclusions),
		(SELECT coalesce(max(id), 0) FROM hosts),
		(SELECT coalesce(max(id), 0) FROM batch_hosts)`).Scan(&a[0], &a[1], &a[2], &a[3], &a[4], &a[5], &a[6], &a[7], &a[8])
	return fmt.Sprint(a), err
}

// remember returns the kept answer for key, or works it out with f and
// keeps it. A failure is not kept.
func remember[T any](s *Store, key string, f func() (T, error)) (T, error) {
	fp, err := s.fingerprint()
	if err != nil {
		return f()
	}
	s.memo.mu.Lock()
	if s.memo.fp != fp {
		s.memo.fp, s.memo.vals = fp, map[string]any{}
	}
	v, ok := s.memo.vals[key]
	s.memo.mu.Unlock()
	if ok {
		return v.(T), nil
	}
	out, err := f()
	if err != nil {
		return out, err
	}
	// Kept only if the case did not change while it was worked out.
	if now, err := s.fingerprint(); err == nil && now == fp {
		s.memo.mu.Lock()
		if s.memo.fp == fp {
			if len(s.memo.vals) >= memoMax {
				s.memo.vals = map[string]any{}
			}
			s.memo.vals[key] = out
		}
		s.memo.mu.Unlock()
	}
	return out, nil
}
