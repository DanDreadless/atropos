package store

import (
	"fmt"
	"strings"
	"time"
)

// carryNotes brings the examiner's tags, comments and group memberships
// from the events of an item's previous run to the same events of its new
// one. An event is the same when it has the same record reference, time
// and time type, and exactly one event of the new run does. Each note
// carried is a new annotation of the same kind and body whose refers_to
// names the one it was carried from; the original stays where it was, on
// the earlier run. A note whose event is not found again, or is found more
// than once, is not carried, and neither is one that was withdrawn. One
// audit entry gives the counts.
func (s *Store) carryNotes(evidenceID, from, to int64) error {
	rows, err := s.w.Query(`SELECT a.id, a.kind, a.body, count(n.id), coalesce(min(n.id), 0)
		FROM annotations a JOIN events o ON o.id = a.event_id
		LEFT JOIN events n ON n.run_id = ? AND n.ts_utc = o.ts_utc AND n.ts_type = o.ts_type AND n.record_ref = o.record_ref
		WHERE o.run_id = ? AND a.kind IN ('tag', 'comment', 'group')
		AND NOT EXISTS (SELECT 1 FROM annotations x WHERE x.kind = 'retract' AND x.refers_to = a.id)
		GROUP BY a.id ORDER BY a.id`, to, from)
	if err != nil {
		return err
	}
	type carry struct {
		from, event int64
		kind, body  string
	}
	var todo []carry
	ambiguous, gone := 0, 0
	seen := map[string]bool{}
	for rows.Next() {
		var c carry
		var matches int
		if err := rows.Scan(&c.from, &c.kind, &c.body, &matches, &c.event); err != nil {
			rows.Close()
			return err
		}
		switch {
		case matches == 0:
			gone++
		case matches > 1:
			ambiguous++
		default:
			// A tag or group given to two old events that are now one, or
			// given twice, is carried once.
			key := fmt.Sprintf("%d\x00%s\x00%s", c.event, c.kind, c.body)
			if c.kind != "comment" {
				key = strings.ToLower(key)
			}
			if !seen[key] {
				seen[key] = true
				todo = append(todo, c)
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(todo)+ambiguous+gone == 0 {
		return nil
	}
	tx, err := s.w.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ins, err := tx.Prepare(`INSERT INTO annotations(event_id,kind,body,refers_to,actor,made_utc) VALUES (?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer ins.Close()
	now := time.Now().UTC().UnixNano()
	for _, c := range todo {
		if _, err := ins.Exec(c.event, c.kind, c.body, c.from, s.Actor, now); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.Audit("annotation.carried", fmt.Sprintf("evidence:%d", evidenceID), map[string]any{
		"from_run": from, "to_run": to, "carried": len(todo),
		"not_carried_found_more_than_once": ambiguous, "not_carried_not_found": gone,
	})
}
