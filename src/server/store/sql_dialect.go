package store

import (
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"
)

type sqlDialect string

const (
	dialectSQLite   sqlDialect = "sqlite"
	dialectLibSQL   sqlDialect = "libsql"
	dialectPostgres sqlDialect = "pgx"
	dialectMySQL    sqlDialect = "mysql"
	dialectMSSQL    sqlDialect = "sqlserver"
)

var errUnsupportedDialectDDL = errors.New("unsupported idempotent DDL statement for SQL dialect")

func normalizeSQLDialect(driver string) (sqlDialect, error) {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "sqlite", "sqlite2", "sqlite3":
		return dialectSQLite, nil
	case "libsql", "turso":
		return dialectLibSQL, nil
	case "postgres", "pgsql", "postgresql", "pgx":
		return dialectPostgres, nil
	case "mysql", "mariadb":
		return dialectMySQL, nil
	case "mssql", "sqlserver":
		return dialectMSSQL, nil
	default:
		return "", fmt.Errorf("unsupported SQL dialect %q", driver)
	}
}

func sqlDriverName(configValue string) (string, error) {
	dialect, err := normalizeSQLDialect(configValue)
	if err != nil {
		return "", err
	}
	return string(dialect), nil
}

func rewriteSQLDialectFunctions(query string, dialect sqlDialect) string {
	if dialect == dialectSQLite || dialect == dialectLibSQL {
		return query
	}
	tokens := lexSQL(query)
	var edits []sqlEdit
	for index := 0; index+5 < len(tokens); index++ {
		if !tokenIs(tokens[index], "strftime") || tokens[index+1].kind != '(' || tokens[index+2].kind != 's' || tokens[index+3].kind != ',' || tokens[index+4].kind != 's' || tokens[index+5].kind != ')' {
			continue
		}
		format := strings.Trim(tokens[index+2].text, "'")
		clock := strings.Trim(tokens[index+4].text, "'")
		if format != "%s" || !strings.EqualFold(clock, "now") {
			continue
		}
		replacement := ""
		switch dialect {
		case dialectPostgres:
			replacement = "EXTRACT(EPOCH FROM NOW())::BIGINT"
		case dialectMySQL:
			replacement = "UNIX_TIMESTAMP()"
		case dialectMSSQL:
			replacement = "DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME())"
		default:
			continue
		}
		edits = append(edits, sqlEdit{start: tokens[index].start, end: tokens[index+5].end, text: replacement})
		index += 5
	}
	return applySQLEdits(query, edits)
}

func rewriteSQLDialectTypes(query string, dialect sqlDialect) string {
	if dialect == dialectSQLite || dialect == dialectLibSQL {
		return query
	}
	tokens := lexSQL(query)
	if len(tokens) > 3 && tokenIs(tokens[0], "ALTER") && tokenIs(tokens[1], "TABLE") {
		for index := 2; index+2 < len(tokens); index++ {
			if !tokenIs(tokens[index], "ADD") {
				continue
			}
			typeIndex := index + 2
			if tokenIs(tokens[index+1], "COLUMN") {
				typeIndex++
			}
			if typeIndex >= len(tokens) {
				return query
			}
			typeName := ""
			if tokenIs(tokens[typeIndex], "INTEGER") {
				typeName = "BIGINT"
			} else if dialect == dialectPostgres && tokenIs(tokens[typeIndex], "BLOB") {
				typeName = "BYTEA"
			} else if dialect == dialectMSSQL && tokenIs(tokens[typeIndex], "TEXT") {
				typeName = "NVARCHAR(MAX)"
			} else if dialect == dialectMSSQL && tokenIs(tokens[typeIndex], "BLOB") {
				typeName = "VARBINARY(MAX)"
			} else if dialect == dialectPostgres && tokenIs(tokens[typeIndex], "DATETIME") {
				typeName = "TIMESTAMP"
			}
			if typeName != "" {
				return applySQLEdits(query, []sqlEdit{{start: tokens[typeIndex].start, end: tokens[typeIndex].end, text: typeName}})
			}
			return query
		}
	}
	if dialect == dialectMySQL {
		query = rewriteMySQLPartialIndex(query)
	}
	query = rewriteIndexedTextTypes(query, dialect)
	tokens = lexSQL(query)
	if dialect == dialectPostgres || dialect == dialectMSSQL {
		var edits []sqlEdit
		for _, token := range tokens {
			if dialect == dialectPostgres && tokenIs(token, "DATETIME") {
				edits = append(edits, sqlEdit{start: token.start, end: token.end, text: "TIMESTAMP"})
			}
			if dialect == dialectMSSQL && tokenIs(token, "TIMESTAMP") {
				edits = append(edits, sqlEdit{start: token.start, end: token.end, text: "DATETIME2"})
			}
		}
		query = applySQLEdits(query, edits)
		tokens = lexSQL(query)
	}
	if dialect == dialectPostgres || dialect == dialectMSSQL {
		var edits []sqlEdit
		for _, token := range tokens {
			if dialect == dialectPostgres && tokenIs(token, "BLOB") {
				edits = append(edits, sqlEdit{start: token.start, end: token.end, text: "BYTEA"})
			}
			if dialect == dialectMSSQL && tokenIs(token, "BLOB") {
				edits = append(edits, sqlEdit{start: token.start, end: token.end, text: "VARBINARY(MAX)"})
			}
		}
		query = applySQLEdits(query, edits)
		tokens = lexSQL(query)
	}
	if len(tokens) < 3 || !tokenIs(tokens[0], "CREATE") {
		return query
	}
	tableIndex := -1
	for index := 1; index < len(tokens); index++ {
		if tokenIs(tokens[index], "TABLE") {
			tableIndex = index
			break
		}
	}
	if tableIndex < 0 {
		return query
	}
	openParen := -1
	for index := tableIndex + 1; index < len(tokens); index++ {
		if tokens[index].kind == '(' {
			openParen = index
			break
		}
	}
	if openParen < 0 {
		return query
	}
	integerColumns := make(map[int]bool)
	var edits []sqlEdit
	depth := 1
	for index := openParen + 1; index < len(tokens); index++ {
		if tokens[index].kind == '(' {
			depth++
			continue
		}
		if tokens[index].kind == ')' {
			depth--
			if depth == 0 {
				break
			}
			continue
		}
		if !tokenIs(tokens[index], "AUTOINCREMENT") {
			continue
		}
		integerIndex := -1
		for previous := index - 1; previous > openParen; previous-- {
			if tokens[previous].kind == ',' || tokens[previous].kind == '(' {
				break
			}
			if tokenIs(tokens[previous], "INTEGER") {
				integerIndex = previous
				break
			}
		}
		if integerIndex < 0 {
			continue
		}
		integerColumns[integerIndex] = true
		switch dialect {
		case dialectPostgres:
			edits = append(edits, sqlEdit{start: tokens[integerIndex].start, end: tokens[integerIndex].end, text: "BIGSERIAL"})
			edits = append(edits, sqlEdit{start: tokens[index].start, end: tokens[index].end})
		case dialectMySQL:
			edits = append(edits, sqlEdit{start: tokens[integerIndex].start, end: tokens[integerIndex].end, text: "BIGINT"})
			edits = append(edits, sqlEdit{start: tokens[index].start, end: tokens[index].end, text: "AUTO_INCREMENT"})
		case dialectMSSQL:
			edits = append(edits, sqlEdit{start: tokens[integerIndex].start, end: tokens[integerIndex].end, text: "BIGINT"})
			edits = append(edits, sqlEdit{start: tokens[integerIndex].end, end: tokens[integerIndex].end, text: " IDENTITY(1,1)"})
			edits = append(edits, sqlEdit{start: tokens[index].start, end: tokens[index].end})
		}
	}
	depth = 1
	for index := openParen + 1; index < len(tokens); index++ {
		if tokens[index].kind == '(' {
			depth++
			continue
		}
		if tokens[index].kind == ')' {
			depth--
			if depth == 0 {
				break
			}
			continue
		}
		if tokenIs(tokens[index], "INTEGER") && !integerColumns[index] {
			edits = append(edits, sqlEdit{start: tokens[index].start, end: tokens[index].end, text: "BIGINT"})
		}
	}
	return applySQLEdits(query, edits)
}

func quoteReservedKeyIdentifier(query string, dialect sqlDialect) string {
	quote := ""
	switch dialect {
	case dialectMySQL:
		quote = "`"
	case dialectMSSQL:
		quote = "["
	default:
		return query
	}
	tokens := lexSQL(query)
	var edits []sqlEdit
	for index, token := range tokens {
		if !tokenIs(token, "KEY") {
			continue
		}
		if index > 0 && (tokenIs(tokens[index-1], "PRIMARY") || tokenIs(tokens[index-1], "FOREIGN") || tokenIs(tokens[index-1], "UNIQUE") || tokenIs(tokens[index-1], "DUPLICATE")) {
			continue
		}
		if dialect == dialectMySQL {
			edits = append(edits, sqlEdit{start: token.start, end: token.end, text: "`" + unquoteSQLIdentifier(token.text) + "`"})
		} else {
			edits = append(edits, sqlEdit{start: token.start, end: token.end, text: quote + unquoteSQLIdentifier(token.text) + "]"})
		}
	}
	return applySQLEdits(query, edits)
}

func rewriteMSSQLLimit(query string) string {
	tokens := lexSQL(query)
	limit := -1
	offset := -1
	orderBy := false
	for index, token := range tokens {
		if tokenIs(token, "ORDER") && index+1 < len(tokens) && tokenIs(tokens[index+1], "BY") {
			orderBy = true
		}
		if tokenIs(token, "LIMIT") {
			limit = index
		}
		if tokenIs(token, "OFFSET") {
			offset = index
		}
	}
	if limit < 0 || limit+1 >= len(tokens) {
		return query
	}
	limitValue := tokens[limit+1]
	limitValueText, limitValueEnd, ok := mssqlPageValue(query, limitValue)
	if !ok {
		return query
	}
	end := limitValueEnd
	offsetValueText := "0"
	if offset >= 0 && offset+1 < len(tokens) && offset > limit {
		var valid bool
		offsetValueText, end, valid = mssqlPageValue(query, tokens[offset+1])
		if !valid {
			return query
		}
	}
	order := ""
	if !orderBy {
		order = "ORDER BY (SELECT NULL) "
	}
	pagination := order + "OFFSET "
	pagination += offsetValueText
	pagination += " ROWS FETCH NEXT "
	pagination += limitValueText
	pagination += " ROWS ONLY"
	return applySQLEdits(query, []sqlEdit{{start: tokens[limit].start, end: end, text: pagination}})
}

func mssqlPageValue(query string, token sqlToken) (string, int, bool) {
	if token.kind == '?' {
		return "?", token.end, true
	}
	if token.kind < '0' || token.kind > '9' {
		return "", token.end, false
	}
	end := token.end
	for end < len(query) && query[end] >= '0' && query[end] <= '9' {
		end++
	}
	return query[token.start:end], end, true
}

func reorderMSSQLLimitArgs(query string, args []driver.NamedValue) []driver.NamedValue {
	tokens := lexSQL(query)
	limit := -1
	offset := -1
	for index, token := range tokens {
		if tokenIs(token, "LIMIT") {
			limit = index
		}
		if tokenIs(token, "OFFSET") {
			offset = index
		}
	}
	if limit < 0 || offset < 0 || limit+1 >= len(tokens) || offset+1 >= len(tokens) || tokens[limit+1].kind != '?' || tokens[offset+1].kind != '?' {
		return args
	}
	limitOrdinal := -1
	offsetOrdinal := -1
	ordinal := 0
	for _, token := range tokens {
		if token.kind != '?' {
			continue
		}
		if token.start == tokens[limit+1].start {
			limitOrdinal = ordinal
		}
		if token.start == tokens[offset+1].start {
			offsetOrdinal = ordinal
		}
		ordinal++
	}
	if limitOrdinal < 0 || offsetOrdinal < 0 || limitOrdinal >= len(args) || offsetOrdinal >= len(args) {
		return args
	}
	copyArgs := append([]driver.NamedValue(nil), args...)
	copyArgs[limitOrdinal], copyArgs[offsetOrdinal] = copyArgs[offsetOrdinal], copyArgs[limitOrdinal]
	for index := range copyArgs {
		copyArgs[index].Ordinal = index + 1
	}
	return copyArgs
}

func mssqlCreateTableTextTypes(tokens []sqlToken, open int) (map[int]string, map[string]bool) {
	columnTypes := make(map[int]string)
	keyColumns := make(map[string]bool)
	for _, name := range []string{"name", "section", "platform", "language", "category", "actor_type", "actor_id", "task_id", "owner_id", "token_hash", "token_prefix", "ip", "filename"} {
		keyColumns[name] = true
	}
	segmentStart := open + 1
	depth := 1
	processSegment := func(start, end int) {
		if start >= end || !isSQLIdentifier(tokens[start]) {
			return
		}
		first := strings.ToLower(unquoteSQLIdentifier(tokens[start].text))
		constraint := first == "unique" || first == "primary" || first == "constraint" || first == "foreign" || first == "check"
		if !constraint {
			unique := false
			for index := start + 1; index < end; index++ {
				if tokenIs(tokens[index], "PRIMARY") || tokenIs(tokens[index], "UNIQUE") {
					unique = true
				}
				if tokenIs(tokens[index], "TEXT") {
					columnTypes[index] = first
				}
			}
			if unique {
				keyColumns[first] = true
			}
			return
		}
		for index := start; index < end; index++ {
			if !tokenIs(tokens[index], "UNIQUE") && !tokenIs(tokens[index], "PRIMARY") {
				continue
			}
			openColumns := index + 1
			for openColumns < end && tokens[openColumns].kind != '(' {
				openColumns++
			}
			for columnIndex := openColumns + 1; columnIndex < end && tokens[columnIndex].kind != ')'; columnIndex++ {
				if isSQLIdentifier(tokens[columnIndex]) {
					keyColumns[strings.ToLower(unquoteSQLIdentifier(tokens[columnIndex].text))] = true
				}
			}
		}
	}
	for index := open + 1; index < len(tokens); index++ {
		switch tokens[index].kind {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				processSegment(segmentStart, index)
				return columnTypes, keyColumns
			}
		case ',':
			if depth == 1 {
				processSegment(segmentStart, index)
				segmentStart = index + 1
			}
		}
	}
	return columnTypes, keyColumns
}

func rewriteIndexedTextTypes(query string, dialect sqlDialect) string {
	if dialect != dialectMySQL && dialect != dialectMSSQL {
		return query
	}
	tokens := lexSQL(query)
	indexed := indexedSQLColumns(tokens)
	var edits []sqlEdit
	for tableIndex, token := range tokens {
		if !tokenIs(token, "TABLE") || tableIndex == 0 || !tokenIs(tokens[tableIndex-1], "CREATE") {
			continue
		}
		nameIndex := tableIndex + 1
		for nameIndex < len(tokens) && (tokenIs(tokens[nameIndex], "IF") || tokenIs(tokens[nameIndex], "NOT") || tokenIs(tokens[nameIndex], "EXISTS")) {
			nameIndex++
		}
		open := nameIndex
		for open < len(tokens) && tokens[open].kind != '(' && tokens[open].kind != ';' {
			open++
		}
		if open >= len(tokens) || tokens[open].kind != '(' {
			continue
		}
		tableName := strings.ToLower(unquoteSQLIdentifier(tokens[open-1].text))
		columnTypes, keyColumns := mssqlCreateTableTextTypes(tokens, open)
		for column := range indexed[tableName] {
			keyColumns[column] = true
		}
		for typeIndex, column := range columnTypes {
			if dialect == dialectMySQL {
				if keyColumns[strings.ToLower(column)] {
					edits = append(edits, sqlEdit{start: tokens[typeIndex].start, end: tokens[typeIndex].end, text: "VARCHAR(191)"})
				}
				continue
			}
			typeName := "NVARCHAR(MAX)"
			if keyColumns[strings.ToLower(column)] {
				typeName = "NVARCHAR(450)"
			}
			edits = append(edits, sqlEdit{start: tokens[typeIndex].start, end: tokens[typeIndex].end, text: typeName})
		}
	}
	return applySQLEdits(query, edits)
}

func indexedSQLColumns(tokens []sqlToken) map[string]map[string]bool {
	indexed := make(map[string]map[string]bool)
	for index, token := range tokens {
		if !tokenIs(token, "INDEX") || index == 0 || !tokenIs(tokens[index-1], "CREATE") {
			continue
		}
		on := index + 1
		for on < len(tokens) && !tokenIs(tokens[on], "ON") && tokens[on].kind != ';' {
			on++
		}
		if on+1 >= len(tokens) || !tokenIs(tokens[on], "ON") {
			continue
		}
		open := on + 1
		for open < len(tokens) && tokens[open].kind != '(' && tokens[open].kind != ';' {
			open++
		}
		if open >= len(tokens) || tokens[open].kind != '(' || open == on+1 {
			continue
		}
		tableName := strings.ToLower(unquoteSQLIdentifier(tokens[open-1].text))
		if indexed[tableName] == nil {
			indexed[tableName] = make(map[string]bool)
		}
		depth := 1
		segmentStart := open + 1
		for columnIndex := open + 1; columnIndex < len(tokens); columnIndex++ {
			switch tokens[columnIndex].kind {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					addIndexedSQLColumn(indexed[tableName], tokens, segmentStart, columnIndex)
					columnIndex = len(tokens)
				}
			case ',':
				if depth == 1 {
					addIndexedSQLColumn(indexed[tableName], tokens, segmentStart, columnIndex)
					segmentStart = columnIndex + 1
				}
			}
		}
	}
	return indexed
}

func addIndexedSQLColumn(indexed map[string]bool, tokens []sqlToken, start, end int) {
	if start >= end || !isSQLIdentifier(tokens[start]) {
		return
	}
	indexed[strings.ToLower(unquoteSQLIdentifier(tokens[start].text))] = true
}

func rewriteMySQLPartialIndex(query string) string {
	tokens := lexSQL(query)
	if len(tokens) < 6 || !tokenIs(tokens[0], "CREATE") {
		return query
	}
	indexKeyword := -1
	for index := 1; index < len(tokens); index++ {
		if tokenIs(tokens[index], "INDEX") {
			indexKeyword = index
			break
		}
	}
	if indexKeyword < 0 {
		return query
	}
	where := -1
	for index := indexKeyword + 1; index < len(tokens); index++ {
		if tokenIs(tokens[index], "WHERE") {
			where = index
			break
		}
	}
	if where < 0 {
		return query
	}
	if indexKeyword > 1 && tokenIs(tokens[indexKeyword-1], "UNIQUE") {
		return query
	}
	edits := []sqlEdit{{start: tokens[where].start, end: len(query)}}
	return strings.TrimSpace(applySQLEdits(query, edits))
}

func rewriteSQLUpsert(query string, dialect sqlDialect) string {
	if dialect == dialectMSSQL {
		return rewriteMSSQLUpsert(query)
	}
	if dialect != dialectMySQL && dialect != dialectPostgres {
		return query
	}
	tokens := lexSQL(query)
	if len(tokens) < 3 || !tokenIs(tokens[0], "INSERT") {
		return query
	}
	if len(tokens) >= 3 && tokenIs(tokens[1], "OR") && tokenIs(tokens[2], "IGNORE") {
		if dialect == dialectMySQL {
			end := tokens[2].end
			text := ""
			if len(tokens) > 3 && tokenIs(tokens[3], "INTO") {
				end = tokens[3].start
				text = " IGNORE "
			}
			query = applySQLEdits(query, []sqlEdit{{start: tokens[0].end, end: end, text: text}})
			return query
		}
		if len(tokens) > 3 && tokenIs(tokens[3], "INTO") {
			query = applySQLEdits(query, []sqlEdit{{start: tokens[0].end, end: tokens[3].start, text: " "}})
		}
		return appendPostgresDoNothing(query, lexSQL(query))
	}
	if dialect != dialectMySQL {
		return query
	}
	if len(tokens) < 6 {
		return query
	}
	conflict := -1
	for index := 1; index+2 < len(tokens); index++ {
		if tokenIs(tokens[index], "ON") && tokenIs(tokens[index+1], "CONFLICT") {
			conflict = index
			break
		}
	}
	if conflict < 0 {
		return query
	}
	do := -1
	for index := conflict + 2; index < len(tokens); index++ {
		if tokenIs(tokens[index], "DO") {
			do = index
			break
		}
	}
	if do < 0 || do+1 >= len(tokens) {
		return query
	}
	if tokenIs(tokens[do+1], "NOTHING") {
		return strings.TrimRight(applySQLEdits(query, []sqlEdit{
			{start: tokens[0].start, end: tokens[0].end, text: "INSERT IGNORE"},
			{start: tokens[conflict].start, end: tokens[do+1].end},
		}), " \t\r\n")
	}
	if !tokenIs(tokens[do+1], "UPDATE") || do+2 >= len(tokens) || !tokenIs(tokens[do+2], "SET") {
		return query
	}
	edits := []sqlEdit{{
		start: tokens[conflict].start,
		end:   tokens[do+2].end,
		text:  "ON DUPLICATE KEY UPDATE",
	}}
	for index := do + 3; index+2 < len(tokens); index++ {
		if tokenIs(tokens[index], "excluded") && tokens[index+1].kind == '.' && isSQLIdentifier(tokens[index+2]) {
			column := unquoteSQLIdentifier(tokens[index+2].text)
			edits = append(edits, sqlEdit{
				start: tokens[index].start,
				end:   tokens[index+2].end,
				text:  "VALUES(" + quoteDialectIdentifier(tokens[index+2], column) + ")",
			})
			index += 2
		}
	}
	return applySQLEdits(query, edits)
}

func rewriteMSSQLUpsert(query string) string {
	tokens := lexSQL(query)
	if len(tokens) >= 8 && tokenIs(tokens[0], "INSERT") && tokenIs(tokens[1], "OR") && tokenIs(tokens[2], "IGNORE") && tokenIs(tokens[3], "INTO") {
		return rewriteMSSQLInsertIgnore(query, tokens)
	}
	if len(tokens) < 12 || !tokenIs(tokens[0], "INSERT") || !tokenIs(tokens[1], "INTO") {
		return query
	}
	conflict := -1
	for index := 2; index+1 < len(tokens); index++ {
		if tokenIs(tokens[index], "ON") && tokenIs(tokens[index+1], "CONFLICT") {
			conflict = index
			break
		}
	}
	if conflict < 0 {
		return query
	}
	tableIndex := 2
	columnsOpen := tableIndex + 1
	if !isSQLIdentifier(tokens[tableIndex]) || tokens[columnsOpen].kind != '(' {
		return query
	}
	columnsClose := matchingSQLParen(tokens, columnsOpen)
	if columnsClose < 0 || columnsClose+2 >= len(tokens) || !tokenIs(tokens[columnsClose+1], "VALUES") || tokens[columnsClose+2].kind != '(' {
		return query
	}
	valuesOpen := columnsClose + 2
	valuesClose := matchingSQLParen(tokens, valuesOpen)
	if valuesClose < 0 || conflict <= valuesClose {
		return query
	}
	if conflict+2 >= len(tokens) || tokens[conflict+2].kind != '(' {
		return query
	}
	keysOpen := conflict + 2
	keysClose := matchingSQLParen(tokens, keysOpen)
	if keysClose < 0 || keysClose+2 >= len(tokens) || !tokenIs(tokens[keysClose+1], "DO") {
		return query
	}
	action := tokens[keysClose+2]
	if !tokenIs(action, "NOTHING") && (!tokenIs(action, "UPDATE") || keysClose+4 >= len(tokens) || !tokenIs(tokens[keysClose+3], "SET")) {
		return query
	}
	columns := sqlListItems(query, tokens, columnsOpen+1, columnsClose)
	keys := sqlListItems(query, tokens, keysOpen+1, keysClose)
	if len(columns) == 0 || len(keys) == 0 {
		return query
	}
	var predicates []string
	for _, key := range keys {
		predicates = append(predicates, "target."+key+" = source."+key)
	}
	columnList := query[tokens[columnsOpen].start:tokens[columnsClose].end]
	valueList := query[tokens[valuesOpen].start:tokens[valuesClose].end]
	var sourceColumns []string
	for _, column := range columns {
		sourceColumns = append(sourceColumns, "source."+column)
	}
	statement := "MERGE INTO " + tokens[tableIndex].text + " WITH (HOLDLOCK) AS target USING (VALUES " + valueList + ") AS source " + columnList + " ON " + strings.Join(predicates, " AND ")
	if tokenIs(action, "UPDATE") {
		statementEnd := len(query)
		for index := keysClose + 4; index < len(tokens); index++ {
			if tokens[index].kind == ';' {
				statementEnd = tokens[index].start
				break
			}
		}
		assignments := query[tokens[keysClose+4].start:statementEnd]
		assignmentTokens := lexSQL(assignments)
		var edits []sqlEdit
		for index := 0; index+2 < len(assignmentTokens); index++ {
			if tokenIs(assignmentTokens[index], "excluded") && assignmentTokens[index+1].kind == '.' && isSQLIdentifier(assignmentTokens[index+2]) {
				edits = append(edits, sqlEdit{start: assignmentTokens[index].start, end: assignmentTokens[index+2].end, text: "source." + assignmentTokens[index+2].text})
				index += 2
				continue
			}
			if strings.EqualFold(unquoteSQLIdentifier(assignmentTokens[index].text), unquoteSQLIdentifier(tokens[tableIndex].text)) && assignmentTokens[index+1].kind == '.' && isSQLIdentifier(assignmentTokens[index+2]) {
				edits = append(edits, sqlEdit{start: assignmentTokens[index].start, end: assignmentTokens[index+1].end, text: "target."})
				index++
			}
		}
		assignments = applySQLEdits(assignments, edits)
		statement += " WHEN MATCHED THEN UPDATE SET " + assignments
	}
	statement += " WHEN NOT MATCHED THEN INSERT " + columnList + " VALUES (" + strings.Join(sourceColumns, ", ") + ");"
	return statement
}

func rewriteMSSQLInsertIgnore(query string, tokens []sqlToken) string {
	tableIndex := 4
	if !isSQLIdentifier(tokens[tableIndex]) {
		return query
	}
	tableName := strings.ToLower(unquoteSQLIdentifier(tokens[tableIndex].text))
	keyColumns := []string(nil)
	switch tableName {
	case "srv_manpages", "manpages":
		keyColumns = []string{"name", "section", "platform", "language"}
	case "maintenance_probe", "srv_maintenance_probe":
		keyColumns = []string{"id"}
	default:
		return query
	}
	columnsOpen := tableIndex + 1
	if tokens[columnsOpen].kind != '(' {
		return query
	}
	columnsClose := matchingSQLParen(tokens, columnsOpen)
	if columnsClose < 0 || columnsClose+2 >= len(tokens) || !tokenIs(tokens[columnsClose+1], "VALUES") || tokens[columnsClose+2].kind != '(' {
		return query
	}
	valuesOpen := columnsClose + 2
	columns := sqlListItems(query, tokens, columnsOpen+1, columnsClose)
	for _, key := range keyColumns {
		found := false
		for _, column := range columns {
			if strings.EqualFold(unquoteSQLIdentifier(column), key) {
				found = true
				break
			}
		}
		if !found {
			return query
		}
	}
	var predicates []string
	for _, key := range keyColumns {
		predicates = append(predicates, "target."+key+" = source."+key)
	}
	statementEnd := len(query)
	for index := valuesOpen + 1; index < len(tokens); index++ {
		if tokens[index].kind == ';' {
			statementEnd = tokens[index].start
			break
		}
	}
	columnList := query[tokens[columnsOpen].start:tokens[columnsClose].end]
	valueRows := strings.TrimSpace(query[tokens[valuesOpen].start:statementEnd])
	var sourceColumns []string
	for _, column := range columns {
		sourceColumns = append(sourceColumns, "source."+column)
	}
	return "MERGE INTO " + tokens[tableIndex].text + " WITH (HOLDLOCK) AS target USING (VALUES " + valueRows + ") AS source " + columnList + " ON " + strings.Join(predicates, " AND ") + " WHEN NOT MATCHED THEN INSERT " + columnList + " VALUES (" + strings.Join(sourceColumns, ", ") + ");"
}

func matchingSQLParen(tokens []sqlToken, open int) int {
	if open < 0 || open >= len(tokens) || tokens[open].kind != '(' {
		return -1
	}
	depth := 0
	for index := open; index < len(tokens); index++ {
		switch tokens[index].kind {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return index
			}
		}
	}
	return -1
}

func sqlListItems(query string, tokens []sqlToken, start, end int) []string {
	var items []string
	itemStart := start
	depth := 0
	for index := start; index <= end; index++ {
		if index < end && tokens[index].kind == '(' {
			depth++
		} else if index < end && tokens[index].kind == ')' {
			depth--
		}
		if index == end || tokens[index].kind == ',' && depth == 0 {
			if itemStart < index {
				items = append(items, strings.TrimSpace(query[tokens[itemStart].start:tokens[index-1].end]))
			}
			itemStart = index + 1
		}
	}
	return items
}

func appendPostgresDoNothing(query string, tokens []sqlToken) string {
	insertAt := len(query)
	for index := len(tokens) - 1; index >= 0; index-- {
		if tokens[index].kind == 'c' {
			insertAt = tokens[index].start
			continue
		}
		if tokens[index].text == ";" {
			insertAt = tokens[index].start
		}
		break
	}
	statement := strings.TrimRight(query[:insertAt], " \t\r\n")
	return statement + " ON CONFLICT DO NOTHING" + query[insertAt:]
}

func quoteDialectIdentifier(token sqlToken, value string) string {
	if token.kind == 'q' && len(token.text) > 0 && token.text[0] == '`' {
		return "`" + strings.ReplaceAll(value, "`", "``") + "`"
	}
	return value
}

// rebindSQLPlaceholders converts positional question-mark parameters for the
// PostgreSQL and MSSQL database/sql drivers. SQL strings, quoted identifiers,
// and comments are preserved by the shared SQL lexer.
func rebindSQLPlaceholders(query string, dialect sqlDialect) string {
	if dialect != dialectPostgres && dialect != dialectMSSQL {
		return query
	}
	tokens := lexSQL(query)
	var output strings.Builder
	output.Grow(len(query) + 16)
	position, ordinal := 0, 0
	for _, token := range tokens {
		if token.kind != '?' {
			continue
		}
		output.WriteString(query[position:token.start])
		ordinal++
		if dialect == dialectPostgres {
			fmt.Fprintf(&output, "$%d", ordinal)
		} else {
			fmt.Fprintf(&output, "@p%d", ordinal)
		}
		position = token.end
	}
	if ordinal == 0 {
		return query
	}
	output.WriteString(query[position:])
	return output.String()
}

type sqlEdit struct {
	start int
	end   int
	text  string
}

type schemaObject struct {
	start int
	end   int
	name  string
}

func rewriteIdempotentDDL(query string, dialect sqlDialect) (string, error) {
	statement := strings.TrimSpace(query)
	if dialect != dialectSQLite && dialect != dialectLibSQL && dialect != dialectPostgres && dialect != dialectMySQL && dialect != dialectMSSQL {
		return "", fmt.Errorf("%w: unknown dialect %q", errUnsupportedDialectDDL, dialect)
	}
	if dialect == dialectMySQL {
		return rewriteMySQLIndexGuard(statement), nil
	}
	if dialect == dialectSQLite || dialect == dialectLibSQL || dialect == dialectPostgres {
		return rewritePostgresAddColumnGuard(statement, dialect)
	}
	return rewriteMSSQLIdempotentDDL(statement)
}

func rewriteMySQLIndexGuard(statement string) string {
	tokens := lexSQL(statement)
	if len(tokens) < 6 || !tokenIs(tokens[0], "CREATE") {
		return statement
	}
	indexKeyword := -1
	for index := 1; index < len(tokens); index++ {
		if tokenIs(tokens[index], "INDEX") {
			indexKeyword = index
			break
		}
	}
	if indexKeyword < 0 || indexKeyword+3 >= len(tokens) || !tokenIs(tokens[indexKeyword+1], "IF") || !tokenIs(tokens[indexKeyword+2], "NOT") || !tokenIs(tokens[indexKeyword+3], "EXISTS") {
		return statement
	}
	return applySQLEdits(statement, []sqlEdit{{
		start: tokens[indexKeyword].end,
		end:   tokens[indexKeyword+4].start,
		text:  " ",
	}})
}

func rewritePostgresAddColumnGuard(statement string, dialect sqlDialect) (string, error) {
	if dialect != dialectPostgres {
		return statement, nil
	}
	tokens := lexSQL(statement)
	if len(tokens) < 5 || !tokenIs(tokens[0], "ALTER") || !tokenIs(tokens[1], "TABLE") {
		return statement, nil
	}
	addIndex := -1
	for index := 2; index < len(tokens); index++ {
		if tokenIs(tokens[index], "ADD") {
			addIndex = index
			break
		}
	}
	if addIndex < 0 {
		return statement, nil
	}
	if addIndex+1 < len(tokens) && tokenIs(tokens[addIndex+1], "COLUMN") {
		addIndex++
	}
	if addIndex+2 < len(tokens) && tokenIs(tokens[addIndex+1], "IF") && tokenIs(tokens[addIndex+2], "NOT") {
		return statement, nil
	}
	if addIndex+1 >= len(tokens) || !isSQLIdentifier(tokens[addIndex+1]) {
		return "", fmt.Errorf("%w: malformed ALTER TABLE ADD COLUMN", errUnsupportedDialectDDL)
	}
	insertAt := tokens[addIndex].end
	return statement[:insertAt] + " IF NOT EXISTS" + statement[insertAt:], nil
}

func rewriteMSSQLIdempotentDDL(statement string) (string, error) {
	tokens := lexSQL(statement)
	if len(tokens) < 3 {
		return statement, nil
	}
	if tokenIs(tokens[0], "CREATE") {
		return rewriteMSSQLCreate(statement, tokens)
	}
	if tokenIs(tokens[0], "ALTER") {
		return rewriteMSSQLAddColumn(statement, tokens)
	}
	return statement, nil
}

func rewriteMSSQLCreate(statement string, tokens []sqlToken) (string, error) {
	objectTypeIndex := 1
	if tokenIs(tokens[objectTypeIndex], "UNIQUE") || tokenIs(tokens[objectTypeIndex], "FULLTEXT") || tokenIs(tokens[objectTypeIndex], "SPATIAL") {
		objectTypeIndex++
	}
	if objectTypeIndex >= len(tokens) {
		return "", fmt.Errorf("%w: incomplete CREATE statement", errUnsupportedDialectDDL)
	}
	if tokenIs(tokens[objectTypeIndex], "TABLE") {
		return rewriteMSSQLCreateTable(statement, tokens, objectTypeIndex)
	}
	if tokenIs(tokens[objectTypeIndex], "INDEX") {
		return rewriteMSSQLCreateIndex(statement, tokens, objectTypeIndex)
	}
	return statement, nil
}

func rewriteMSSQLCreateTable(statement string, tokens []sqlToken, tableKeyword int) (string, error) {
	ifExistsStart := tableKeyword + 1
	nameIndex := ifExistsStart
	if nameIndex+2 < len(tokens) && tokenIs(tokens[nameIndex], "IF") && tokenIs(tokens[nameIndex+1], "NOT") && tokenIs(tokens[nameIndex+2], "EXISTS") {
		nameIndex += 3
	}
	object, ok := readSchemaObject(tokens, nameIndex)
	if !ok {
		return "", fmt.Errorf("%w: malformed CREATE TABLE", errUnsupportedDialectDDL)
	}
	qualified := mssqlQualified(object.name)
	withoutGuard := applySQLEdits(statement, []sqlEdit{{
		start: tokens[ifExistsStart].start,
		end:   objectTokenEnd(tokens, ifExistsStart, object.end),
		text:  qualified,
	}})
	guardName := strings.ReplaceAll(qualified, "'", "''")
	return "IF OBJECT_ID(N'" + guardName + "', N'U') IS NULL " + withoutGuard, nil
}

func rewriteMSSQLCreateIndex(statement string, tokens []sqlToken, indexKeyword int) (string, error) {
	nameIndex := indexKeyword + 1
	if nameIndex+2 < len(tokens) && tokenIs(tokens[nameIndex], "IF") && tokenIs(tokens[nameIndex+1], "NOT") && tokenIs(tokens[nameIndex+2], "EXISTS") {
		nameIndex += 3
	}
	indexObject, ok := readSchemaObject(tokens, nameIndex)
	if !ok {
		return "", fmt.Errorf("%w: malformed CREATE INDEX", errUnsupportedDialectDDL)
	}
	onIndex := indexObject.end
	for onIndex < len(tokens) && !tokenIs(tokens[onIndex], "ON") {
		onIndex++
	}
	if onIndex+1 >= len(tokens) || !tokenIs(tokens[onIndex], "ON") {
		return "", fmt.Errorf("%w: CREATE INDEX is missing ON table", errUnsupportedDialectDDL)
	}
	tableObject, ok := readSchemaObject(tokens, onIndex+1)
	if !ok {
		return "", fmt.Errorf("%w: malformed CREATE INDEX table", errUnsupportedDialectDDL)
	}
	qualifiedTable := mssqlQualified(tableObject.name)
	qualifiedIndex := strings.ReplaceAll(indexObject.name, "'", "''")
	edits := []sqlEdit{
		{start: tokens[indexKeyword].start, end: tokens[indexKeyword].end, text: "INDEX"},
		{start: tokens[indexKeyword+1].start, end: objectTokenEnd(tokens, indexKeyword+1, indexObject.end), text: indexObject.name},
		{start: tokens[onIndex+1].start, end: objectTokenEnd(tokens, onIndex+1, tableObject.end), text: qualifiedTable},
	}
	withoutGuard := applySQLEdits(statement, edits)
	guard := "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'" + qualifiedIndex + "' AND object_id = OBJECT_ID(N'" + strings.ReplaceAll(qualifiedTable, "'", "''") + "')) "
	return guard + withoutGuard, nil
}

func rewriteMSSQLAddColumn(statement string, tokens []sqlToken) (string, error) {
	if len(tokens) < 5 || !tokenIs(tokens[1], "TABLE") {
		return statement, nil
	}
	addIndex := -1
	for index := 2; index < len(tokens); index++ {
		if tokenIs(tokens[index], "ADD") {
			addIndex = index
			break
		}
	}
	if addIndex < 0 {
		return statement, nil
	}
	columnIndex := addIndex + 1
	if columnIndex < len(tokens) && tokenIs(tokens[columnIndex], "COLUMN") {
		columnIndex++
	}
	tableObject, ok := readSchemaObject(tokens, 2)
	if !ok || columnIndex >= len(tokens) || !isSQLIdentifier(tokens[columnIndex]) {
		return "", fmt.Errorf("%w: malformed ALTER TABLE ADD COLUMN", errUnsupportedDialectDDL)
	}
	qualifiedTable := mssqlQualified(tableObject.name)
	qualifiedLiteral := strings.ReplaceAll(qualifiedTable, "'", "''")
	column := unquoteSQLIdentifier(tokens[columnIndex].text)
	guard := "IF COL_LENGTH(N'" + qualifiedLiteral + "', N'" + strings.ReplaceAll(column, "'", "''") + "') IS NULL "
	return guard + "ALTER TABLE " + qualifiedTable + " ADD " + statement[tokens[columnIndex].start:], nil
}

func readSchemaObject(tokens []sqlToken, index int) (schemaObject, bool) {
	if index >= len(tokens) || !isSQLIdentifier(tokens[index]) {
		return schemaObject{}, false
	}
	start, end := index, index+1
	var parts []string
	parts = append(parts, unquoteSQLIdentifier(tokens[index].text))
	for end+1 < len(tokens) && tokens[end].kind == '.' && isSQLIdentifier(tokens[end+1]) {
		parts = append(parts, unquoteSQLIdentifier(tokens[end+1].text))
		end += 2
	}
	return schemaObject{start: start, end: end, name: strings.Join(parts, ".")}, true
}

func objectTokenEnd(tokens []sqlToken, start, end int) int {
	if end > start && end-1 < len(tokens) {
		return tokens[end-1].end
	}
	return tokens[start].end
}

func mssqlQualified(name string) string {
	parts := strings.Split(name, ".")
	if len(parts) == 1 {
		parts = append([]string{"dbo"}, parts...)
	}
	for index, part := range parts {
		parts[index] = "[" + strings.ReplaceAll(part, "]", "]]") + "]"
	}
	return strings.Join(parts, ".")
}

func applySQLEdits(query string, edits []sqlEdit) string {
	if len(edits) == 0 {
		return query
	}
	sortSQLEdits(edits)
	var output strings.Builder
	position := 0
	for _, edit := range edits {
		if edit.start < position || edit.end < edit.start || edit.end > len(query) {
			continue
		}
		output.WriteString(query[position:edit.start])
		output.WriteString(edit.text)
		position = edit.end
	}
	output.WriteString(query[position:])
	return output.String()
}

func sortSQLEdits(edits []sqlEdit) {
	for index := 1; index < len(edits); index++ {
		for current := index; current > 0 && edits[current].start < edits[current-1].start; current-- {
			edits[current], edits[current-1] = edits[current-1], edits[current]
		}
	}
}

func tokenIs(token sqlToken, value string) bool {
	return token.kind == 'w' && strings.EqualFold(token.text, value)
}

func isSQLIdentifier(token sqlToken) bool {
	return token.kind == 'w' || token.kind == 'q'
}

func unquoteSQLIdentifier(identifier string) string {
	if len(identifier) >= 2 && (identifier[0] == '"' && identifier[len(identifier)-1] == '"' || identifier[0] == '`' && identifier[len(identifier)-1] == '`' || identifier[0] == '[' && identifier[len(identifier)-1] == ']') {
		inner := identifier[1 : len(identifier)-1]
		if identifier[0] == '[' {
			return strings.ReplaceAll(inner, "]]", "]")
		}
		return inner
	}
	return identifier
}
