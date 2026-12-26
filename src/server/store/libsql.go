package store

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/tursodatabase/libsql-client-go/libsql"
)

func libSQLDataSource(rawURL string) (string, error) {
	rawURL = strings.TrimSpace(rawURL)
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return "", fmt.Errorf("libsql database requires a valid libsql:// or https:// server URL")
	}
	if parsed.Scheme != "libsql" && parsed.Scheme != "https" && parsed.Scheme != "http" {
		return "", fmt.Errorf("libsql database URL must use libsql://, https:// or permitted private-network http://")
	}
	if parsed.Scheme == "http" && !libSQLHostIsPrivate(parsed.Hostname()) {
		return "", fmt.Errorf("libsql http:// database URL is allowed only for loopback or private-network hosts")
	}
	query := parsed.Query()
	for _, key := range []string{"authToken", "auth_token", "jwt", "tls"} {
		if query.Has(key) {
			return "", fmt.Errorf("libsql database URL must not contain the %s query parameter", key)
		}
	}
	return parsed.String(), nil
}

func libSQLHostIsPrivate(host string) bool {
	if address, err := netip.ParseAddr(host); err == nil {
		return privateLibSQLAddress(address)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return false
	}
	for _, address := range addresses {
		if !privateLibSQLAddress(address) {
			return false
		}
	}
	return true
}

func privateLibSQLAddress(address netip.Addr) bool {
	address = address.Unmap()
	return address.IsLoopback() || address.IsPrivate()
}

func openLibSQLDataSource(rawURL, token string, logger QueryLogger) (*sql.DB, error) {
	dsn, err := libSQLDataSource(rawURL)
	if err != nil {
		return nil, err
	}
	var options []libsql.Option
	if token = strings.TrimSpace(token); token != "" {
		options = append(options, libsql.WithAuthToken(token))
	}
	connector, err := libsql.NewConnector(dsn, options...)
	if err != nil {
		return nil, redactLibSQLError(err, dsn)
	}
	return sql.OpenDB(queryLoggingConnector{connector: connector, logger: logger, prefixObjects: true, dialect: dialectLibSQL}), nil
}

func openLibSQLHandlesWithOffline(rawURL, token string, logger QueryLogger, pool connectionPoolConfig, allowOffline bool) (*sql.DB, *sql.DB, error) {
	readConn, err := openLibSQLDataSource(rawURL, token, logger)
	if err != nil {
		return nil, nil, err
	}
	writeConn, err := openLibSQLDataSource(rawURL, token, logger)
	if err != nil {
		_ = readConn.Close()
		return nil, nil, err
	}
	pool = libSQLConnectionPool(pool)
	for _, connection := range []*sql.DB{readConn, writeConn} {
		connection.SetMaxOpenConns(pool.maxOpen)
		connection.SetMaxIdleConns(pool.maxIdle)
		connection.SetConnMaxLifetime(pool.maxLifetime)
		connection.SetConnMaxIdleTime(pool.maxIdleTime)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var ping int
	if err := writeConn.QueryRowContext(ctx, "SELECT 1").Scan(&ping); err != nil {
		if allowOffline {
			return readConn, writeConn, nil
		}
		_ = readConn.Close()
		_ = writeConn.Close()
		return nil, nil, redactLibSQLError(err, rawURL)
	}
	return readConn, writeConn, nil
}

func libSQLConnectionPool(configured connectionPoolConfig) connectionPoolConfig {
	configured.maxOpen = 1
	configured.maxIdle = 0
	configured.maxLifetime = libSQLConnMaxLifetime(configured.maxLifetime)
	configured.maxIdleTime = libSQLConnMaxIdleTime(configured.maxIdleTime)
	return configured
}

func libSQLConnMaxLifetime(configured time.Duration) time.Duration {
	const protocolStreamLifetimeLimit = 5 * time.Second
	if configured <= 0 || configured > protocolStreamLifetimeLimit {
		return protocolStreamLifetimeLimit
	}
	return configured
}

func libSQLConnMaxIdleTime(configured time.Duration) time.Duration {
	const protocolStreamIdleLimit = 5 * time.Second
	if configured <= 0 || configured > protocolStreamIdleLimit {
		return protocolStreamIdleLimit
	}
	return configured
}

func redactLibSQLError(err error, dsn string) error {
	if err == nil {
		return nil
	}
	message := err.Error()
	if dsn != "" {
		message = strings.ReplaceAll(message, dsn, "[database URL]")
	}
	if parsed, parseErr := url.Parse(dsn); dsn != "" && parseErr == nil {
		for _, key := range []string{"authToken", "auth_token", "jwt"} {
			if value := parsed.Query().Get(key); value != "" {
				message = strings.ReplaceAll(message, value, "[redacted]")
			}
		}
	}
	return fmt.Errorf("%s", message)
}
