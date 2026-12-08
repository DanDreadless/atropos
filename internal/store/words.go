package store

import (
	"sort"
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
	type part struct {
		match string
		docs  int64
	}
	var parts []part
	for _, p := range c.words {
		e, docs, ok := s.expand(p)
		if !ok {
			return c, false
		}
		parts = append(parts, part{e, docs})
	}
	// The rarest first: an event the walk passes over is then usually
	// passed over at the first question. Ties keep the order typed.
	sort.SliceStable(parts, func(i, j int) bool { return parts[i].docs < parts[j].docs })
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
	// One question of the word index for each word, so an event without the
	// first is passed over after one: a single question for all of them
	// costs as much for an event holding none as for one holding all.
	exists := make([]string, len(parts))
	args := make([]any, len(parts))
	for i, p := range parts {
		exists[i], args[i] = wordsExists, p.match
	}
	walk.where[at] = "(" + strings.Join(exists, " AND ") + ")"
	walk.args = append(append(append([]any(nil), walk.args[:q]...), args...), walk.args[q+1:]...)
	return walk, true
}

// expand turns one phrase as ftsPhrase writes it into one the word index
// answers quickly for a single event: exact words as they are, and a typed
// prefix (its last word) as the words in the index beginning with it.
// Punctuation separates words as the tokenizer does, so "svc-backup" is
// the word svc followed by a word beginning backup, and becomes
// ("svc backup" OR "svc backups"). docs is about how many events hold it
// (the fewest holding any one of its words), for ordering the questions.
func (s *Store) expand(phrase string) (match string, docs int64, ok bool) {
	prefix := strings.HasSuffix(phrase, "*")
	text := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSuffix(phrase, "*"), `"`), `"`)
	// Only text the tokenizer splits and folds simply: ASCII, whose words
	// are letters, digits, "_" and "$", lower-cased as the index stores
	// them; anything else ASCII separates words.
	var words []string
	cur := strings.Builder{}
	for _, r := range text {
		switch {
		case r >= utf8.RuneSelf:
			return "", 0, false
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '$':
			cur.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			cur.WriteRune(r + 'a' - 'A')
		default:
			if cur.Len() > 0 {
				words = append(words, cur.String())
				cur.Reset()
			}
		}
	}
	if cur.Len() > 0 {
		words = append(words, cur.String())
	}
	// A typed prefix ending in punctuation ("ws-"*) asks for no partial
	// word, which is not what the index would answer: leave it.
	if len(words) == 0 || len(words) > 8 || prefix && !isWordByte(text[len(text)-1]) {
		return "", 0, false
	}
	docs = -1
	least := func(n int64) {
		if docs < 0 || n < docs {
			docs = n
		}
	}
	exactWords := words
	if prefix {
		exactWords = words[:len(words)-1]
	}
	for _, w := range exactWords {
		var n int64
		if err := s.r.QueryRow(`SELECT doc FROM events_fts_vocab WHERE term = ?`, w).Scan(&n); err != nil {
			n = 0 // not in the index: no event holds it
		}
		least(n)
	}
	lead := strings.Join(words[:len(words)-1], " ")
	if lead != "" {
		lead += " "
	}
	last := words[len(words)-1]
	if !prefix {
		return `"` + lead + last + `"`, docs, true
	}
	rows, err := s.r.Query(`SELECT term, doc FROM events_fts_vocab WHERE term >= ? AND term < ? LIMIT ?`, last, last+string(utf8.MaxRune), maxExpansion+1)
	if err != nil {
		return "", 0, false
	}
	defer rows.Close()
	var terms []string
	var sum int64
	for rows.Next() {
		var t string
		var n int64
		if rows.Scan(&t, &n) != nil || !strings.HasPrefix(t, last) || strings.Contains(t, `"`) {
			return "", 0, false
		}
		terms = append(terms, `"`+lead+t+`"`)
		sum += n
	}
	if rows.Err() != nil || len(terms) == 0 || len(terms) > maxExpansion {
		return "", 0, false
	}
	least(sum)
	return "(" + strings.Join(terms, " OR ") + ")", docs, true
}

func isWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '$'
}
