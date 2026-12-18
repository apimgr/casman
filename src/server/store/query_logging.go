package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"time"

	"github.com/casapps/casman/src/common/requestinfo"
	"modernc.org/sqlite"
)

type QueryLogger func(string, time.Duration, int64, int, error)

type queryLogFunc = QueryLogger

type queryLoggingConnector struct {
	dsn           string
	driver        driver.Driver
	connector     driver.Connector
	logger        QueryLogger
	prefixObjects bool
}

func (c queryLoggingConnector) Connect(ctx context.Context) (driver.Conn, error) {
	var connection driver.Conn
	var err error
	if c.connector != nil {
		connection, err = c.connector.Connect(ctx)
	} else {
		connection, err = c.driver.Open(c.dsn)
	}
	if err != nil {
		return nil, err
	}
	return queryLoggingConn{Conn: connection, logger: c.logger, prefixObjects: c.prefixObjects}, nil
}

func (c queryLoggingConnector) Driver() driver.Driver {
	return queryLoggingDriver{connector: c}
}

type queryLoggingDriver struct {
	connector queryLoggingConnector
}

func (d queryLoggingDriver) Open(string) (driver.Conn, error) {
	return d.connector.Connect(context.Background())
}

type queryLoggingConn struct {
	driver.Conn
	logger        QueryLogger
	prefixObjects bool
}

func (c queryLoggingConn) Prepare(query string) (driver.Stmt, error) {
	statement, err := c.Conn.Prepare(c.rewrite(query))
	if err != nil {
		return nil, err
	}
	return queryLoggingStmt{Stmt: statement, query: query, logger: c.logger}, nil
}

func (c queryLoggingConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	var statement driver.Stmt
	var err error
	if preparer, ok := c.Conn.(driver.ConnPrepareContext); ok {
		statement, err = preparer.PrepareContext(ctx, c.rewrite(query))
	} else {
		statement, err = c.Conn.Prepare(c.rewrite(query))
	}
	if err != nil {
		return nil, err
	}
	return queryLoggingStmt{Stmt: statement, query: query, logger: c.logger}, nil
}

func (c queryLoggingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	executor, ok := c.Conn.(driver.ExecerContext)
	if !ok && (!c.prefixObjects || len(splitSQLStatements(query)) == 1) {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	statements := []string{query}
	if c.prefixObjects {
		statements = splitSQLStatements(query)
	}
	if len(statements) > 1 && len(args) != 0 {
		err := errors.New("multi-statement database commands cannot use query arguments")
		c.log(ctx, query, time.Since(started), 0, len(args), err)
		return nil, err
	}
	var result driver.Result
	var affected int64
	var err error
	for _, statement := range statements {
		if executor != nil {
			result, err = executor.ExecContext(ctx, c.rewrite(statement), args)
			if errors.Is(err, driver.ErrSkip) {
				executor = nil
			} else if err != nil {
				break
			} else if result != nil {
				count, countErr := result.RowsAffected()
				if countErr == nil {
					affected += count
				}
			}
		}
		if executor == nil {
			var statementHandle driver.Stmt
			if preparer, supportsContext := c.Conn.(driver.ConnPrepareContext); supportsContext {
				statementHandle, err = preparer.PrepareContext(ctx, c.rewrite(statement))
			} else {
				statementHandle, err = c.Conn.Prepare(c.rewrite(statement))
			}
			if err != nil {
				break
			}
			if contextStatement, supportsContext := statementHandle.(driver.StmtExecContext); supportsContext {
				result, err = contextStatement.ExecContext(ctx, args)
			} else {
				err = errors.New("database driver does not support context-aware statement execution")
			}
			closeErr := statementHandle.Close()
			if err == nil {
				err = closeErr
			}
			if err != nil {
				break
			}
			if result != nil {
				count, countErr := result.RowsAffected()
				if countErr == nil {
					affected += count
				}
			}
		}
	}
	c.log(ctx, query, time.Since(started), affected, len(args), err)
	return result, err
}

func (c queryLoggingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	queryer, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	rows, err := queryer.QueryContext(ctx, c.rewrite(query), args)
	if err != nil {
		c.log(ctx, query, time.Since(started), 0, len(args), err)
		return nil, err
	}
	return &queryLoggingRows{Rows: rows, query: query, started: started, args: len(args), logger: c.logger, ctx: ctx}, nil
}

func (c queryLoggingConn) rewrite(query string) string {
	if !c.prefixObjects {
		return query
	}
	return prefixDatabaseObjects(query)
}

func (c queryLoggingConn) log(ctx context.Context, query string, elapsed time.Duration, rows int64, args int, err error) {
	requestinfo.RecordDatabaseDuration(ctx, elapsed)
	if c.logger != nil {
		c.logger(query, elapsed, rows, args, err)
	}
}

type queryLoggingStmt struct {
	driver.Stmt
	query  string
	logger queryLogFunc
}

func (s queryLoggingStmt) Exec(args []driver.Value) (driver.Result, error) {
	executor, ok := s.Stmt.(driver.StmtExecContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	return executor.ExecContext(context.Background(), namedDriverValues(args))
}

func (s queryLoggingStmt) Query(args []driver.Value) (driver.Rows, error) {
	queryer, ok := s.Stmt.(driver.StmtQueryContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	return queryer.QueryContext(context.Background(), namedDriverValues(args))
}

func namedDriverValues(args []driver.Value) []driver.NamedValue {
	values := make([]driver.NamedValue, len(args))
	for index, value := range args {
		values[index] = driver.NamedValue{Ordinal: index + 1, Value: value}
	}
	return values
}

func (s queryLoggingStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	executor, ok := s.Stmt.(driver.StmtExecContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	result, err := executor.ExecContext(ctx, args)
	var affected int64
	if result != nil {
		affected, _ = result.RowsAffected()
	}
	elapsed := time.Since(started)
	requestinfo.RecordDatabaseDuration(ctx, elapsed)
	if s.logger != nil {
		s.logger(s.query, elapsed, affected, len(args), err)
	}
	return result, err
}

func (s queryLoggingStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	queryer, ok := s.Stmt.(driver.StmtQueryContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	rows, err := queryer.QueryContext(ctx, args)
	elapsed := time.Since(started)
	if err != nil {
		requestinfo.RecordDatabaseDuration(ctx, elapsed)
		if s.logger != nil {
			s.logger(s.query, elapsed, 0, len(args), err)
		}
		return nil, err
	}
	return &queryLoggingRows{Rows: rows, query: s.query, started: started, args: len(args), logger: s.logger, ctx: ctx}, nil
}

type queryLoggingRows struct {
	driver.Rows
	query   string
	started time.Time
	args    int
	count   int64
	logger  queryLogFunc
	ctx     context.Context
	logged  bool
}

func (r *queryLoggingRows) Next(values []driver.Value) error {
	err := r.Rows.Next(values)
	if err == nil {
		r.count++
	} else if errors.Is(err, io.EOF) {
		r.finish(nil)
	} else {
		r.finish(err)
	}
	return err
}

func (r *queryLoggingRows) Close() error {
	err := r.Rows.Close()
	r.finish(err)
	return err
}

func (r *queryLoggingRows) finish(err error) {
	if r.logged {
		return
	}
	r.logged = true
	elapsed := time.Since(r.started)
	requestinfo.RecordDatabaseDuration(r.ctx, elapsed)
	if r.logger != nil {
		r.logger(r.query, elapsed, r.count, r.args, err)
	}
}

func openWithQueryLogger(path string, logger queryLogFunc) (*sql.DB, error) {
	if logger == nil {
		return sql.Open("sqlite", path)
	}
	return openWithDriver(&sqlite.Driver{}, path, logger, false), nil
}

func openWithDriver(driverInstance driver.Driver, dsn string, logger QueryLogger, prefixObjects bool) *sql.DB {
	connector := queryLoggingConnector{dsn: dsn, driver: driverInstance, logger: logger, prefixObjects: prefixObjects}
	return sql.OpenDB(connector)
}
