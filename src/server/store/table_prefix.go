package store

import "strings"

type sqlToken struct {
	start int
	end   int
	kind  byte
	text  string
}

func databaseObjectName(name string, remote bool) string {
	lowerName := strings.ToLower(name)
	if !remote || strings.HasPrefix(lowerName, "srv_") || strings.HasPrefix(lowerName, "sqlite_") || strings.HasPrefix(lowerName, "pragma_") || lowerName == "information_schema" || lowerName == "pg_catalog" || lowerName == "sys" || lowerName == "dbo" {
		return name
	}
	return "srv_" + name
}

func prefixDatabaseObjects(query string) string {
	return rewriteDatabaseObjects(query, true)
}

func rewriteDatabaseObjects(query string, remote bool) string {
	if !remote {
		return query
	}
	tokens := lexSQL(query)
	if len(tokens) == 0 {
		return query
	}
	var replacements strings.Builder
	replacements.Grow(len(query) + 128)
	position := 0
	createStatement := false
	dropStatement := false
	createIndex := false
	indexNameSeen := false
	expectName := byte(0)
	renameTarget := false
	changes := make(map[int]string)
	for index, token := range tokens {
		upper := strings.ToUpper(token.text)
		if token.kind == 'w' || token.kind == 'q' {
			name := strings.ToLower(strings.Trim(token.text, "\"`"))
			if strings.HasSuffix(name, "_fts") {
				changes[index] = prefixedToken(token, remote)
			}
		}
		if token.kind == ';' {
			createStatement = false
			dropStatement = false
			createIndex = false
			indexNameSeen = false
			expectName = 0
			renameTarget = false
			continue
		}
		if expectName != 0 {
			if token.kind == 'w' && (upper == "IF" || upper == "NOT" || upper == "EXISTS" || upper == "OR" || upper == "IGNORE" || upper == "REPLACE") {
				continue
			}
			if token.kind == 'w' || token.kind == 'q' {
				if token.kind == 'w' && strings.EqualFold(token.text, "pragma_table_info") {
					if index+2 < len(tokens) && tokens[index+1].kind == '(' && (tokens[index+2].kind == 'w' || tokens[index+2].kind == 'q' || tokens[index+2].kind == 's') {
						changes[index+2] = prefixedToken(tokens[index+2], remote)
					}
				} else {
					changes[index] = prefixedToken(token, remote)
				}
				if expectName == 'i' {
					indexNameSeen = true
				}
			}
			expectName = 0
			continue
		}
		if token.kind == 'w' && (upper == "TABLE_INFO" && index+1 < len(tokens) && tokens[index+1].kind == '(' || upper == "PRAGMA_TABLE_INFO" && index+1 < len(tokens) && tokens[index+1].kind == '(') {
			if index+2 < len(tokens) && (tokens[index+2].kind == 'w' || tokens[index+2].kind == 'q' || tokens[index+2].kind == 's') {
				changes[index+2] = prefixedToken(tokens[index+2], remote)
			}
			continue
		}
		if token.kind == 's' && index >= 2 && tokens[index-1].kind == '=' && strings.EqualFold(tokens[index-2].text, "content") {
			changes[index] = prefixedToken(token, remote)
			continue
		}
		if token.kind != 'w' {
			continue
		}
		switch upper {
		case "CREATE":
			createStatement = true
			dropStatement = false
			createIndex = false
			indexNameSeen = false
		case "DROP":
			createStatement = false
			dropStatement = true
			createIndex = false
			indexNameSeen = false
		case "INDEX":
			if createStatement || dropStatement {
				createIndex = createStatement
				expectName = 'i'
			}
		case "TABLE":
			expectName = 't'
			createIndex = false
		case "FROM", "JOIN", "INTO", "REFERENCES":
			expectName = 't'
		case "UPDATE":
			if index > 0 && tokenIs(tokens[index-1], "DO") || index > 1 && tokenIs(tokens[index-1], "KEY") && tokenIs(tokens[index-2], "DUPLICATE") {
				continue
			}
			expectName = 't'
		case "ON":
			if createIndex && indexNameSeen {
				expectName = 't'
				indexNameSeen = false
			}
		case "RENAME":
			// RENAME COLUMN changes a column identifier, which is not table-mapped.
			renameTarget = index+1 >= len(tokens) || tokens[index+1].kind != 'w' || !strings.EqualFold(tokens[index+1].text, "COLUMN")
		case "TO":
			if renameTarget {
				expectName = 't'
				renameTarget = false
			}
		}
	}
	for index, token := range tokens {
		if replacement, ok := changes[index]; ok {
			replacements.WriteString(query[position:token.start])
			replacements.WriteString(replacement)
			position = token.end
		}
	}
	if position == 0 {
		return query
	}
	replacements.WriteString(query[position:])
	return replacements.String()
}

func prefixedToken(token sqlToken, remote bool) string {
	switch token.kind {
	case 'q':
		quote := token.text[0]
		closingQuote := quote
		if quote == '[' {
			closingQuote = ']'
		}
		inner := token.text[1 : len(token.text)-1]
		inner = strings.ReplaceAll(inner, string([]byte{closingQuote, closingQuote}), string(closingQuote))
		name := databaseObjectName(inner, remote)
		return string(quote) + strings.ReplaceAll(name, string(closingQuote), strings.Repeat(string(closingQuote), 2)) + string(closingQuote)
	case 's':
		inner := token.text[1 : len(token.text)-1]
		inner = strings.ReplaceAll(inner, "''", "'")
		name := databaseObjectName(inner, remote)
		return "'" + strings.ReplaceAll(name, "'", "''") + "'"
	default:
		return databaseObjectName(token.text, remote)
	}
}

func lexSQL(query string) []sqlToken {
	tokens := make([]sqlToken, 0, 64)
	for index := 0; index < len(query); {
		current := query[index]
		if current == ' ' || current == '\t' || current == '\n' || current == '\r' {
			index++
			continue
		}
		if current == '-' && index+1 < len(query) && query[index+1] == '-' {
			index += 2
			for index < len(query) && query[index] != '\n' {
				index++
			}
			continue
		}
		if current == '/' && index+1 < len(query) && query[index+1] == '*' {
			index += 2
			for index+1 < len(query) && (query[index] != '*' || query[index+1] != '/') {
				index++
			}
			if index+1 < len(query) {
				index += 2
			}
			continue
		}
		if current == '\'' || current == '"' || current == '`' || current == '[' {
			start, quote := index, current
			closingQuote := quote
			if quote == '[' {
				closingQuote = ']'
			}
			index++
			for index < len(query) {
				if query[index] == closingQuote {
					if index+1 < len(query) && query[index+1] == closingQuote {
						index += 2
						continue
					}
					index++
					break
				}
				index++
			}
			kind := byte('s')
			if quote != '\'' {
				kind = 'q'
			}
			tokens = append(tokens, sqlToken{start: start, end: index, kind: kind, text: query[start:index]})
			continue
		}
		if isSQLWordStart(current) {
			start := index
			index++
			for index < len(query) && isSQLWord(query[index]) {
				index++
			}
			tokens = append(tokens, sqlToken{start: start, end: index, kind: 'w', text: query[start:index]})
			continue
		}
		tokens = append(tokens, sqlToken{start: index, end: index + 1, kind: current, text: query[index : index+1]})
		index++
	}
	return tokens
}

func isSQLWordStart(value byte) bool {
	return value == '_' || value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z'
}

func isSQLWord(value byte) bool {
	return isSQLWordStart(value) || value >= '0' && value <= '9' || value == '$'
}

func splitSQLStatements(query string) []string {
	tokens := lexSQL(query)
	statements := make([]string, 0, 4)
	start := 0
	for _, token := range tokens {
		if token.kind != ';' {
			continue
		}
		if statement := strings.TrimSpace(query[start:token.start]); statement != "" {
			statements = append(statements, statement)
		}
		start = token.end
	}
	if statement := strings.TrimSpace(query[start:]); statement != "" {
		statements = append(statements, statement)
	}
	return statements
}
