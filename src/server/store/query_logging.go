package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"time"

	"github.com/apimgr/casman/src/common/requestinfo"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/microsoft/go-mssqldb"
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
	dialect       sqlDialect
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
	return queryLoggingConn{Conn: connection, logger: c.logger, prefixObjects: c.prefixObjects, dialect: c.dialect, state: &queryLoggingConnState{}}, nil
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
	dialect       sqlDialect
	state         *queryLoggingConnState
}

type queryLoggingConnState struct {
	invalid atomic.Bool
}

func (c queryLoggingConn) Close() error {
	if c.dialect == dialectLibSQL && c.state != nil && c.state.invalid.Load() {
		return nil
	}
	return c.Conn.Close()
}

func (c queryLoggingConn) ResetSession(ctx context.Context) error {
	resetter, ok := c.Conn.(driver.SessionResetter)
	if !ok {
		return nil
	}
	err := resetter.ResetSession(ctx)
	c.invalidateIfBroken(ctx, err)
	return err
}

func (c queryLoggingConn) IsValid() bool {
	if c.state != nil && c.state.invalid.Load() {
		return false
	}
	validator, ok := c.Conn.(driver.Validator)
	return !ok || validator.IsValid()
}

func (c queryLoggingConn) invalidateIfBroken(ctx context.Context, err error) {
	if c.dialect != dialectLibSQL || c.state == nil {
		return
	}
	if ctx != nil && ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		c.state.invalid.Store(true)
		return
	}
	if err != nil {
		message := strings.ToLower(err.Error())
		if strings.Contains(message, "baton") || strings.Contains(message, "stream handle") || strings.Contains(message, "stream is closed") || strings.Contains(message, "stream_expired") || strings.Contains(message, "stream expired") {
			c.state.invalid.Store(true)
		}
	}
}

func (c queryLoggingConn) Prepare(query string) (driver.Stmt, error) {
	rewritten, err := c.rewrite(query)
	if err != nil {
		return nil, err
	}
	statement, err := c.Conn.Prepare(rewritten)
	if err != nil {
		return nil, err
	}
	return queryLoggingStmt{Stmt: statement, query: query, logger: c.logger, dialect: c.dialect, state: c.state}, nil
}

func (c queryLoggingConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	rewritten, err := c.rewrite(query)
	if err != nil {
		return nil, err
	}
	var statement driver.Stmt
	if preparer, ok := c.Conn.(driver.ConnPrepareContext); ok {
		statement, err = preparer.PrepareContext(ctx, rewritten)
	} else {
		statement, err = c.Conn.Prepare(rewritten)
	}
	if err != nil {
		return nil, err
	}
	return queryLoggingStmt{Stmt: statement, query: query, logger: c.logger, dialect: c.dialect, state: c.state}, nil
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
	if c.dialect == dialectMSSQL && len(statements) == 1 {
		args = reorderMSSQLLimitArgs(query, args)
	}
	var result driver.Result
	var affected int64
	var err error
	for _, statement := range statements {
		rewritten, rewriteErr := c.rewrite(statement)
		if rewriteErr != nil {
			err = rewriteErr
			break
		}
		if executor != nil {
			result, err = executor.ExecContext(ctx, rewritten, args)
			if errors.Is(err, driver.ErrSkip) {
				executor = nil
			} else if err != nil {
				if !isIdempotentSchemaError(statement, err, c.dialect) {
					break
				}
				err = nil
				result = driver.RowsAffected(0)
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
				statementHandle, err = preparer.PrepareContext(ctx, rewritten)
			} else {
				statementHandle, err = c.Conn.Prepare(rewritten)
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
				if !isIdempotentSchemaError(statement, err, c.dialect) {
					break
				}
				err = nil
				result = driver.RowsAffected(0)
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
	c.invalidateIfBroken(ctx, err)
	return result, err
}

func (c queryLoggingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	queryer, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	if c.dialect == dialectMSSQL {
		args = reorderMSSQLLimitArgs(query, args)
	}
	rewritten, err := c.rewrite(query)
	if err != nil {
		c.log(ctx, query, time.Since(started), 0, len(args), err)
		return nil, err
	}
	rows, err := queryer.QueryContext(ctx, rewritten, args)
	if err != nil {
		c.log(ctx, query, time.Since(started), 0, len(args), err)
		c.invalidateIfBroken(ctx, err)
		return nil, err
	}
	return &queryLoggingRows{Rows: rows, query: query, started: started, args: len(args), logger: c.logger, ctx: ctx, dialect: c.dialect, state: c.state}, nil
}

func (c queryLoggingConn) rewrite(query string) (string, error) {
	if c.prefixObjects {
		query = prefixDatabaseObjects(query)
	}
	if c.dialect == "" {
		return query, nil
	}
	query = rewriteSQLDialectFunctions(query, c.dialect)
	query = rewriteSQLDialectTypes(query, c.dialect)
	if c.dialect == dialectMSSQL {
		query = rewriteMSSQLLimit(query)
	}
	query = rewriteSQLUpsert(query, c.dialect)
	query = quoteReservedKeyIdentifier(query, c.dialect)
	query, err := rewriteIdempotentDDL(query, c.dialect)
	if err != nil {
		return "", err
	}
	return rebindSQLPlaceholders(query, c.dialect), nil
}

func isDuplicateMySQLIndexError(query string, err error, dialect sqlDialect) bool {
	if dialect != dialectMySQL {
		return false
	}
	var databaseError *mysql.MySQLError
	if !errors.As(err, &databaseError) || databaseError.Number != 1061 {
		return false
	}
	tokens := lexSQL(query)
	if len(tokens) < 2 || !tokenIs(tokens[0], "CREATE") {
		return false
	}
	for _, token := range tokens[1:] {
		if tokenIs(token, "INDEX") {
			return true
		}
		if tokenIs(token, "TABLE") || tokenIs(token, "VIEW") {
			return false
		}
	}
	return false
}

func isIdempotentSchemaError(query string, err error, dialect sqlDialect) bool {
	if err == nil {
		return false
	}
	if isDuplicateMySQLIndexError(query, err, dialect) {
		return true
	}
	if !isAddColumnStatement(query) {
		return false
	}
	switch dialect {
	case dialectSQLite, dialectLibSQL:
		return strings.Contains(strings.ToLower(err.Error()), "duplicate column name")
	case dialectPostgres:
		var databaseError *pgconn.PgError
		return errors.As(err, &databaseError) && databaseError.Code == "42701"
	case dialectMySQL:
		var databaseError *mysql.MySQLError
		return errors.As(err, &databaseError) && databaseError.Number == 1060
	case dialectMSSQL:
		var databaseError mssql.Error
		return errors.As(err, &databaseError) && databaseError.Number == 2705
	default:
		return false
	}
}

func isAddColumnStatement(query string) bool {
	tokens := lexSQL(query)
	if len(tokens) < 4 || !tokenIs(tokens[0], "ALTER") || !tokenIs(tokens[1], "TABLE") {
		return false
	}
	for index := 2; index < len(tokens); index++ {
		if tokenIs(tokens[index], "ADD") {
			return true
		}
		if tokenIs(tokens[index], ";") {
			return false
		}
	}
	return false
}

func (c queryLoggingConn) log(ctx context.Context, query string, elapsed time.Duration, rows int64, args int, err error) {
	requestinfo.RecordDatabaseDuration(ctx, elapsed)
	if c.logger != nil {
		c.logger(query, elapsed, rows, args, err)
	}
}

type queryLoggingStmt struct {
	driver.Stmt
	query   string
	logger  queryLogFunc
	dialect sqlDialect
	state   *queryLoggingConnState
}

func (s queryLoggingStmt) Exec(args []driver.Value) (driver.Result, error) {
	executor, ok := s.Stmt.(driver.StmtExecContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	named := namedDriverValues(args)
	if s.dialect == dialectMSSQL {
		named = reorderMSSQLLimitArgs(s.query, named)
	}
	return executor.ExecContext(context.Background(), named)
}

func (s queryLoggingStmt) Query(args []driver.Value) (driver.Rows, error) {
	queryer, ok := s.Stmt.(driver.StmtQueryContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	named := namedDriverValues(args)
	if s.dialect == dialectMSSQL {
		named = reorderMSSQLLimitArgs(s.query, named)
	}
	return queryer.QueryContext(context.Background(), named)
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
	if s.dialect == dialectMSSQL {
		args = reorderMSSQLLimitArgs(s.query, args)
	}
	result, err := executor.ExecContext(ctx, args)
	if isIdempotentSchemaError(s.query, err, s.dialect) {
		result = driver.RowsAffected(0)
		err = nil
	}
	var affected int64
	if result != nil {
		affected, _ = result.RowsAffected()
	}
	elapsed := time.Since(started)
	requestinfo.RecordDatabaseDuration(ctx, elapsed)
	if s.logger != nil {
		s.logger(s.query, elapsed, affected, len(args), err)
	}
	(queryLoggingConn{dialect: s.dialect, state: s.state}).invalidateIfBroken(ctx, err)
	return result, err
}

func (s queryLoggingStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	queryer, ok := s.Stmt.(driver.StmtQueryContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	if s.dialect == dialectMSSQL {
		args = reorderMSSQLLimitArgs(s.query, args)
	}
	rows, err := queryer.QueryContext(ctx, args)
	elapsed := time.Since(started)
	if err != nil {
		requestinfo.RecordDatabaseDuration(ctx, elapsed)
		if s.logger != nil {
			s.logger(s.query, elapsed, 0, len(args), err)
		}
		(queryLoggingConn{dialect: s.dialect, state: s.state}).invalidateIfBroken(ctx, err)
		return nil, err
	}
	return &queryLoggingRows{Rows: rows, query: s.query, started: started, args: len(args), logger: s.logger, ctx: ctx, dialect: s.dialect, state: s.state}, nil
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
	dialect sqlDialect
	state   *queryLoggingConnState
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
	(queryLoggingConn{dialect: r.dialect, state: r.state}).invalidateIfBroken(r.ctx, err)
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

func openWithDriverDialect(driverInstance driver.Driver, dsn string, logger QueryLogger, prefixObjects bool, dialect sqlDialect) *sql.DB {
	connector := queryLoggingConnector{dsn: dsn, driver: driverInstance, logger: logger, prefixObjects: prefixObjects, dialect: dialect}
	return sql.OpenDB(connector)
}
