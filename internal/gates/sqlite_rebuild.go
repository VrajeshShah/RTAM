package gates

import (
	"regexp"
	"sort"
	"strings"
)

var (
	reSQLCommentBlock  = regexp.MustCompile(`(?s)/\*.*?\*/`)
	reSQLCommentLine   = regexp.MustCompile(`--[^\n]*`)
	reSQLCreateTable   = regexp.MustCompile(`(?is)^\s*create\s+table\s+(?:if\s+not\s+exists\s+)?(?:[a-z0-9_]+\.)?([` + "`" + `"\[]?[a-z0-9_]+[` + "`" + `"\]]?)\s*\(`)
	reSQLInsertSelect  = regexp.MustCompile(`(?is)^\s*insert\s+(?:or\s+\w+\s+)?into\s+(?:[a-z0-9_]+\.)?([` + "`" + `"\[]?[a-z0-9_]+[` + "`" + `"\]]?).*?\bselect\b.*?\bfrom\s+(?:[a-z0-9_]+\.)?([` + "`" + `"\[]?[a-z0-9_]+[` + "`" + `"\]]?)`)
	reSQLDropTable     = regexp.MustCompile(`(?is)^\s*drop\s+table\s+(?:if\s+exists\s+)?(?:[a-z0-9_]+\.)?([` + "`" + `"\[]?[a-z0-9_]+[` + "`" + `"\]]?)\s*$`)
	reSQLRenameTableTo = regexp.MustCompile(`(?is)^\s*alter\s+table\s+(?:[a-z0-9_]+\.)?([` + "`" + `"\[]?[a-z0-9_]+[` + "`" + `"\]]?)\s+rename\s+to\s+([` + "`" + `"\[]?[a-z0-9_]+[` + "`" + `"\]]?)\s*$`)
)

func normalizeSQLIdent(raw string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(raw), "`\"[]"))
}

func cleanSQLStatement(stmt string) string {
	s := reSQLCommentBlock.ReplaceAllString(stmt, " ")
	s = reSQLCommentLine.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

// DetectSQLiteTableRebuilds identifies tables undergoing SQLite's official ordered rebuild sequence:
//  1. CREATE TABLE <tmp> (...)
//  2. INSERT INTO <tmp> ... SELECT ... FROM <orig>
//  3. DROP TABLE <orig>
//  4. ALTER TABLE <tmp> RENAME TO <orig>
//
// Any missing step, wrong source table, or out-of-order statement is rejected (not listed).
func DetectSQLiteTableRebuilds(stmts []string) []string {
	type rebuildTrack struct {
		createIdx int
		insertIdx int
		dropIdx   int
		origTable string
	}
	tracks := map[string]*rebuildTrack{}
	rebuilt := map[string]bool{}

	for i, raw := range stmts {
		s := cleanSQLStatement(raw)
		if s == "" {
			continue
		}
		if m := reSQLCreateTable.FindStringSubmatch(s); m != nil {
			tmp := normalizeSQLIdent(m[1])
			tracks[tmp] = &rebuildTrack{createIdx: i, insertIdx: -1, dropIdx: -1}
			continue
		}
		if m := reSQLInsertSelect.FindStringSubmatch(s); m != nil {
			tmp, orig := normalizeSQLIdent(m[1]), normalizeSQLIdent(m[2])
			if tr, ok := tracks[tmp]; ok && tr.createIdx < i && tmp != orig {
				tr.insertIdx = i
				tr.origTable = orig
			}
			continue
		}
		if m := reSQLDropTable.FindStringSubmatch(s); m != nil {
			orig := normalizeSQLIdent(m[1])
			for _, tr := range tracks {
				if tr.origTable == orig && tr.insertIdx >= 0 && tr.insertIdx < i && tr.dropIdx < 0 {
					tr.dropIdx = i
				}
			}
			continue
		}
		if m := reSQLRenameTableTo.FindStringSubmatch(s); m != nil {
			tmp, target := normalizeSQLIdent(m[1]), normalizeSQLIdent(m[2])
			if tr, ok := tracks[tmp]; ok && tr.origTable == target && tr.dropIdx >= 0 && tr.dropIdx < i {
				rebuilt[target] = true
			}
		}
	}

	var out []string
	for name := range rebuilt {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
