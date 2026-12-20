package server

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/apimgr/casman/src/metrics"
)

func (s *Server) setDBWriteObserver() {
	if s == nil || s.handlers == nil {
		return
	}
	db := s.handlers.Database()
	if db == nil {
		return
	}
	db.SetWriteObserver(databaseWriteObserver(s.metrics))
}

func databaseWriteObserver(collector *metrics.Metrics) func(time.Duration, int) {
	if collector == nil {
		return nil
	}
	return func(wait time.Duration, retries int) {
		for range retries {
			collector.RecordDBBusyRetry()
		}
		collector.ObserveDBWriteWait(wait)
	}
}

func (s *Server) observeDBQuery(query string, duration time.Duration, rows int64, argumentCount int, err error) {
	if s == nil {
		return
	}
	if s.metrics != nil {
		operation, table, ok := databaseMetricLabels(query)
		if ok {
			s.metrics.RecordDBQuery(operation, table, duration)
			if err != nil {
				s.metrics.RecordDBError(operation, databaseMetricErrorType(err))
			}
		}
	}
	if s.cfg != nil && s.cfg.Server.Debug.LogQueries {
		s.debugLogDB(query, duration, rows, argumentCount, err)
	}
}

func databaseMetricLabels(query string) (string, string, bool) {
	if semicolon := strings.IndexByte(query, ';'); semicolon >= 0 && strings.TrimSpace(query[semicolon+1:]) != "" {
		return "", "", false
	}
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(query)))
	if len(fields) < 2 {
		return "", "", false
	}
	operation := fields[0]
	var tableIndex int
	switch operation {
	case "select":
		operation = "select"
		for index := 1; index < len(fields); index++ {
			if fields[index] == "from" {
				tableIndex = index + 1
				break
			}
		}
	case "insert", "replace":
		operation = "insert"
		for index := 1; index < len(fields); index++ {
			if fields[index] == "into" {
				tableIndex = index + 1
				break
			}
		}
	case "update":
		operation = "update"
		tableIndex = 1
		if len(fields) > 2 && (fields[1] == "or" || fields[1] == "only") {
			tableIndex = 2
			if fields[1] == "or" && len(fields) > 3 {
				tableIndex = 3
			}
		}
	case "delete":
		operation = "delete"
		for index := 1; index < len(fields); index++ {
			if fields[index] == "from" {
				tableIndex = index + 1
				break
			}
		}
	default:
		return "", "", false
	}
	if tableIndex <= 0 || tableIndex >= len(fields) {
		return "", "", false
	}
	table := strings.Trim(fields[tableIndex], "`\"[](),;")
	if table == "" {
		return "", "", false
	}
	for _, char := range table {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '_' && char != '.' {
			return "", "", false
		}
	}
	return operation, table, true
}

func databaseMetricErrorType(err error) string {
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(strings.ToLower(err.Error()), "timeout") || strings.Contains(strings.ToLower(err.Error()), "deadline") {
		return "timeout"
	}
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "unique constraint") || strings.Contains(message, "duplicate") {
		return "duplicate"
	}
	if strings.Contains(message, "constraint") {
		return "constraint"
	}
	if strings.Contains(message, "connection") || strings.Contains(message, "database is closed") || strings.Contains(message, "unable to open") {
		return "connection"
	}
	return "other"
}
