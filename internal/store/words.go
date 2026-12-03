package store

import (
	"strings"
	"time"
	"unicode/utf8"
)

// A page of a word search can be found two ways. wordsIn gathers every
// event holding the words and then sorts them: its time grows with how
// many there are (about four seconds for two million of ten million).
// wordsExists walks the timeline in order and asks the word index of each
// event in turn: a page of a common word fills within a few thousand
// events, in milliseconds, but a rare word may need the whole timeline
// walked. Both choose the same events.
const (
	wordsIn     = "e.id IN (SELECT rowid FROM events_fts WHERE events_fts MATCH ?)"
	wordsExists = "EXISTS (SELECT 1 FROM events_fts f WHERE events_fts MATCH ? AND f.rowid = e.id)"
)

// wordsBudget is how long the walk may take before the matches are
// gathered instead.
const wordsBudget = 500 * time.Millisecond

// commonAt is how many matches make a word common enough to walk for.
const commonAt = 20000

// maxExpansion is the most words one typed prefix is turned into.
const maxExpansion = 16

// wordWalk gives the search with its words asked of each event in turn,
// when that is likely to be quicker: the words are common, and each is a
// single word. A bare word is a prefix ("carol" finds "carols"), and the
// word index answers a prefix for one event as slowly as for all of them,
// so each prefix is first turned into the words in the index that begin
// with it (at most maxExpansion), which it answers quickly.
func (s *Store) wordWalk(c compiled, sparse bool) (compiled, bool) {
	at := -1
	for i, w := range c.where {
		if w == wordsIn {
			at = i
		}
	}
	if at < 0 || sparse || s.noWalk {
		return c, false
	}
	var parts []string
	for _, p := range c.words {
		e, ok := s.expand(p)
		if !ok {
			return c, false
		}
		parts = append(parts, e)
	}
	match := strings.Join(c.words, " AND ")
	var n int
	if err := s.r.QueryRow(`SELECT count(*) FROM (SELECT rowid FROM events_fts WHERE events_fts MATCH ? LIMIT ?)`, match, commonAt).Scan(&n); err != nil || n < commonAt {
		return c, false
	}
	// The MATCH argument is the one in the args whose value is match.
	walk := compiled{where: append([]string(nil), c.where...), args: append([]any(nil), c.args...)}
	walk.where[at] = wordsExists
	q := 0
	for _, w := range c.where[:at] {
		q += strings.Count(w, "?")
	}
	if q >= len(walk.args) || walk.args[q] != match {
		return c, false
	}
	walk.args[q] = strings.Join(parts, " AND ")
	return walk, true
}

// expand turns one phrase as ftsPhrase writes it into one the word index
// answers quickly for a single event: an exact single word as it is, a
// prefix of a single word as the words beginning with it.
func (s *Store) expand(phrase string) (string, bool) {
	prefix := strings.HasSuffix(phrase, "*")
	word := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSuffix(phrase, "*"), `"`), `"`)
	// Only words the tokenizer keeps whole and folds simply: ASCII letters,
	// digits, "_" and "$", lower-cased as the index stores them.
	if word == "" {
		return "", false
	}
	for _, r := range word {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '$') {
			return "", false
		}
	}
	word = strings.ToLower(word)
	if !prefix {
		return `"` + word + `"`, true
	}
	rows, err := s.r.Query(`SELECT term FROM events_fts_vocab WHERE term >= ? AND term < ? LIMIT ?`, word, word+string(utf8.MaxRune), maxExpansion+1)
	if err != nil {
		return "", false
	}
	defer rows.Close()
	var terms []string
	for rows.Next() {
		var t string
		if rows.Scan(&t) != nil || !strings.HasPrefix(t, word) || strings.Contains(t, `"`) {
			return "", false
		}
		terms = append(terms, `"`+t+`"`)
	}
	if rows.Err() != nil || len(terms) == 0 || len(terms) > maxExpansion {
		return "", false
	}
	return "(" + strings.Join(terms, " OR ") + ")", true
}
