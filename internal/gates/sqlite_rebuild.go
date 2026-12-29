package gates

import (
	"regexp"
	"sort"
	"strings"
)

var (
	reSQLCreateTable   = regexp.MustCompile(`(?is)^\s*create\s+table\s+(?:if\s+not\s+exists\s+)?(?:[a-z0-9_]+\.)?([` + "`" + `"\[]?[a-z0-9_]+[` + "`" + `"\]]?)\s*\(`)
	reSQLInsertSelect  = regexp.MustCompile(`(?is)^\s*insert\s+(?:or\s+\w+\s+)?into\s+(?:[a-z0-9_]+\.)?([` + "`" + `"\[]?[a-z0-9_]+[` + "`" + `"\]]?).*?\bselect\b.*?\bfrom\s+(?:[a-z0-9_]+\.)?([` + "`" + `"\[]?[a-z0-9_]+[` + "`" + `"\]]?)`)
	reSQLDropTable     = regexp.MustCompile(`(?is)^\s*drop\s+table\s+(?:if\s+exists\s+)?(?:[a-z0-9_]+\.)?([` + "`" + `"\[]?[a-z0-9_]+[` + "`" + `"\]]?)\s*$`)
	reSQLRenameTableTo = regexp.MustCompile(`(?is)^\s*alter\s+table\s+(?:[a-z0-9_]+\.)?([` + "`" + `"\[]?[a-z0-9_]+[` + "`" + `"\]]?)\s+rename\s+to\s+([` + "`" + `"\[]?[a-z0-9_]+[` + "`" + `"\]]?)\s*$`)
)

func normalizeSQLIdent(raw string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(raw), "`\"[]"))
}

// StripSQLComments removes -- and /* ... */ SQL comments while preserving quoted string literals.
func StripSQLComments(sql string) string {
	var b strings.Builder
	b.Grow(len(sql))
	for i := 0; i < len(sql); {
		ch := sql[i]
		if ch == '\'' || ch == '"' || ch == '`' {
			end := consumeQuotedLiteral(sql, i, ch)
			b.WriteString(sql[i:end])
			i = end
			continue
		}
		if ch == '-' && i+1 < len(sql) && sql[i+1] == '-' {
			i = skipLineComment(sql, i+2)
			b.WriteByte(' ')
			continue
		}
		if ch == '/' && i+1 < len(sql) && sql[i+1] == '*' {
			i = skipBlockComment(sql, i+2)
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(ch)
		i++
	}
	return b.String()
}

func skipLineComment(sql string, i int) int {
	for i < len(sql) && sql[i] != '\n' {
		i++
	}
	return i
}

func skipBlockComment(sql string, i int) int {
	for i+1 < len(sql) && (sql[i] != '*' || sql[i+1] != '/') {
		i++
	}
	if i+1 < len(sql) {
		return i + 2
	}
	return len(sql)
}

func consumeQuotedLiteral(sql string, start int, quote byte) int {
	i := start + 1
	for i < len(sql) {
		if sql[i] == quote {
			if i+1 < len(sql) && sql[i+1] == quote {
				i += 2
				continue
			}
			return i + 1
		}
		if quote == '\'' && sql[i] == '\\' && i+1 < len(sql) {
			i += 2
			continue
		}
		i++
	}
	return len(sql)
}

func cleanSQLStatement(stmt string) string {
	return strings.TrimSpace(StripSQLComments(stmt))
}

type rebuildTrack struct {
	createIdx int
	insertIdx int
	dropIdx   int
	origTable string
}

// DetectSQLiteTableRebuilds identifies tables undergoing SQLite's official ordered rebuild sequence:
//  1. CREATE TABLE <tmp> (...)
//  2. INSERT INTO <tmp> ... SELECT ... FROM <orig>
//  3. DROP TABLE <orig>
//  4. ALTER TABLE <tmp> RENAME TO <orig>
//
// Any missing step, wrong source table, or out-of-order statement is rejected (not listed).
func DetectSQLiteTableRebuilds(stmts []string) []string {
	tracks := map[string]*rebuildTrack{}
	rebuilt := map[string]bool{}
	for i, raw := range stmts {
		if s := cleanSQLStatement(raw); s != "" {
			applyRebuildStep(tracks, rebuilt, i, s)
		}
	}
	var out []string
	for name := range rebuilt {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func applyRebuildStep(tracks map[string]*rebuildTrack, rebuilt map[string]bool, idx int, s string) {
	if m := reSQLCreateTable.FindStringSubmatch(s); m != nil {
		tracks[normalizeSQLIdent(m[1])] = &rebuildTrack{createIdx: idx, insertIdx: -1, dropIdx: -1}
		return
	}
	if m := reSQLInsertSelect.FindStringSubmatch(s); m != nil {
		tmp, orig := normalizeSQLIdent(m[1]), normalizeSQLIdent(m[2])
		if tr, ok := tracks[tmp]; ok && tr.createIdx < idx && tmp != orig {
			tr.insertIdx = idx
			tr.origTable = orig
		}
		return
	}
	if m := reSQLDropTable.FindStringSubmatch(s); m != nil {
		recordRebuildDrop(tracks, normalizeSQLIdent(m[1]), idx)
		return
	}
	if m := reSQLRenameTableTo.FindStringSubmatch(s); m != nil {
		tmp, target := normalizeSQLIdent(m[1]), normalizeSQLIdent(m[2])
		if tr, ok := tracks[tmp]; ok && tr.origTable == target && tr.dropIdx >= 0 && tr.dropIdx < idx {
			rebuilt[target] = true
		}
	}
}

func recordRebuildDrop(tracks map[string]*rebuildTrack, orig string, idx int) {
	for _, tr := range tracks {
		if tr.origTable == orig && tr.insertIdx >= 0 && tr.insertIdx < idx && tr.dropIdx < 0 {
			tr.dropIdx = idx
		}
	}
}
