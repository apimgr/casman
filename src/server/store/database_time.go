package store

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

type databaseTimestamp struct {
	time.Time
}

// ParseAppSecretTimestamp parses a persisted application-secret timestamp and
// returns it in UTC.
func ParseAppSecretTimestamp(value any) (time.Time, error) {
	var timestamp databaseTimestamp
	if err := timestamp.Scan(value); err != nil {
		return time.Time{}, err
	}
	if timestamp.IsZero() {
		return time.Time{}, fmt.Errorf("application-secret timestamp is empty")
	}
	return timestamp.UTC(), nil
}

func (timestamp *databaseTimestamp) Scan(value any) error {
	if timestamp == nil {
		return fmt.Errorf("cannot scan a database timestamp into a nil receiver")
	}
	switch typed := value.(type) {
	case nil:
		timestamp.Time = time.Time{}
		return nil
	case time.Time:
		timestamp.Time = typed
		return nil
	case int64:
		timestamp.Time = time.Unix(typed, 0).UTC()
		return nil
	case string:
		return timestamp.parse(typed)
	case []byte:
		return timestamp.parse(string(typed))
	default:
		return fmt.Errorf("unsupported database timestamp type %T", value)
	}
}

func (timestamp *databaseTimestamp) parse(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		timestamp.Time = time.Time{}
		return nil
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
	} {
		parsed, err := time.ParseInLocation(layout, value, time.UTC)
		if err == nil {
			timestamp.Time = parsed
			return nil
		}
	}
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		timestamp.Time = time.Unix(seconds, 0).UTC()
		return nil
	}
	return fmt.Errorf("invalid database timestamp %q", value)
}
