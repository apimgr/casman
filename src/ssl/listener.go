// HTTP and HTTPS listener that serves TLS using Provisioner.GetCertificate
// and redirects eligible cleartext requests to the HTTPS peer.
// Used by src/server/server.go when SSL is enabled. See AI.md PART 15.

package ssl

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ServeBoth runs an HTTP listener on httpAddr (for redirects + ACME HTTP-01
// fallback) and a TLS listener on httpsAddr that uses prov.GetCertificate.
// The TLS listener also includes the tls-alpn-01 NextProtos so lego's
// TLS-ALPN-01 challenges work without a second listener. The function blocks
// until ctx is cancelled or either listener returns a fatal error.
// HTTPTimeouts configures the HTTP and HTTPS listener servers.
type HTTPTimeouts struct {
	Read       time.Duration
	Write      time.Duration
	Idle       time.Duration
	ReadHeader time.Duration
	Stall      time.Duration
}

// HTTPRedirectOptions configures the safe destination and plain HTTP exceptions.
type HTTPRedirectOptions struct {
	HTTPSPort              string
	ResolveHost            func(*http.Request) string
	ServePlain             func(*http.Request) bool
	UnavailableHostMessage func(*http.Request) string
}

type reloadListenerBroker struct {
	listener net.Listener
	mu       sync.RWMutex
	active   *reloadListener
	closed   chan struct{}
	once     sync.Once
}

type reloadListener struct {
	broker *reloadListenerBroker
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newReloadListener(listener net.Listener) *reloadListenerBroker {
	broker := &reloadListenerBroker{listener: listener, closed: make(chan struct{})}
	go broker.accept()
	return broker
}

func (b *reloadListenerBroker) NewListener() *reloadListener {
	return &reloadListener{broker: b, conns: make(chan net.Conn, 128), closed: make(chan struct{})}
}

func (b *reloadListenerBroker) Switch(listener *reloadListener) {
	b.mu.Lock()
	b.active = listener
	b.mu.Unlock()
}

func (b *reloadListenerBroker) accept() {
	for {
		conn, err := b.listener.Accept()
		if err != nil {
			select {
			case <-b.closed:
				return
			default:
				log.Printf("ssl: listener accept failed: %v", err)
				return
			}
		}
		b.mu.RLock()
		active := b.active
		b.mu.RUnlock()
		b.dispatch(conn, active)
	}
}

func (b *reloadListenerBroker) dispatch(conn net.Conn, active *reloadListener) {
	for {
		if active == nil {
			_ = conn.Close()
			return
		}
		select {
		case active.conns <- conn:
			return
		case <-active.closed:
			select {
			case <-b.closed:
				_ = conn.Close()
				return
			default:
			}
			b.mu.RLock()
			active = b.active
			b.mu.RUnlock()
		case <-b.closed:
			_ = conn.Close()
			return
		}
	}
}

func (l *reloadListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *reloadListener) Close() error {
	l.once.Do(func() {
		close(l.closed)
		l.broker.mu.Lock()
		if l.broker.active == l {
			l.broker.active = nil
		}
		l.broker.mu.Unlock()
	})
	return nil
}

func (l *reloadListener) Addr() net.Addr { return l.broker.listener.Addr() }

func (b *reloadListenerBroker) Close() error {
	var err error
	b.once.Do(func() {
		close(b.closed)
		err = b.listener.Close()
	})
	return err
}

// ServeBoth runs the redirect and TLS listeners with documented timeout defaults.
func ServeBoth(ctx context.Context, httpAddr, httpsAddr string, handler http.Handler, prov *Provisioner) error {
	return ServeBothWithTimeoutUpdates(ctx, httpAddr, httpsAddr, handler, prov, HTTPTimeouts{
		Read: 30 * time.Second, Write: 30 * time.Second, Idle: 120 * time.Second,
	}, nil, nil)
}

// ServeBothWithTimeoutUpdates keeps both bound listeners while replacing their
// http.Server instances when timeout updates arrive.
func ServeBothWithTimeoutUpdates(ctx context.Context, httpAddr, httpsAddr string, handler http.Handler, prov *Provisioner, initial HTTPTimeouts, updates <-chan HTTPTimeouts, ready chan<- struct{}) error {
	httpListener, err := net.Listen("tcp", httpAddr)
	if err != nil {
		return fmt.Errorf("http listen: %w", err)
	}
	httpsListener, err := net.Listen("tcp", httpsAddr)
	if err != nil {
		_ = httpListener.Close()
		return fmt.Errorf("https listen: %w", err)
	}
	return ServeBothOnListenersWithTimeoutUpdates(ctx, httpAddr, httpsAddr, httpListener, httpsListener, handler, prov, initial, updates, ready)
}

// ServeBothOnListenersWithTimeoutUpdates serves on sockets bound by the caller,
// allowing privileged listeners to be opened before the process drops root.
func ServeBothOnListenersWithTimeoutUpdates(ctx context.Context, httpAddr, httpsAddr string, httpListener, httpsListener net.Listener, handler http.Handler, prov *Provisioner, initial HTTPTimeouts, updates <-chan HTTPTimeouts, ready chan<- struct{}) error {
	return ServeBothOnListenersWithRedirectOptions(ctx, httpAddr, httpsAddr, httpListener, httpsListener, handler, prov, initial, updates, ready, HTTPRedirectOptions{HTTPSPort: portFromAddr(httpsAddr)})
}

// ServeBothOnListenersWithRedirectOptions serves HTTP challenge/redirect routes and HTTPS.
func ServeBothOnListenersWithRedirectOptions(ctx context.Context, httpAddr, httpsAddr string, httpListener, httpsListener net.Listener, handler http.Handler, prov *Provisioner, initial HTTPTimeouts, updates <-chan HTTPTimeouts, ready chan<- struct{}, redirectOptions HTTPRedirectOptions) error {
	if prov == nil {
		return errors.New("ssl: ServeBoth requires a Provisioner")
	}
	if ctx == nil {
		return errors.New("ssl: ServeBoth requires a context")
	}
	if httpListener == nil || httpsListener == nil {
		return errors.New("ssl: both HTTP and HTTPS listeners are required")
	}
	if initial.Read <= 0 || initial.Write <= 0 || initial.Idle <= 0 {
		initial = HTTPTimeouts{Read: 30 * time.Second, Write: 30 * time.Second, Idle: 120 * time.Second}
	}
	if initial.ReadHeader <= 0 {
		initial.ReadHeader = 10 * time.Second
	}
	if initial.Stall <= 0 {
		initial.Stall = 60 * time.Second
	}
	httpBroker := newReloadListener(httpListener)
	httpsBroker := newReloadListener(httpsListener)
	tlsCfg := DefaultTLSConfig()
	tlsCfg.GetCertificate = prov.GetCertificate
	tlsCfg.NextProtos = append(tlsCfg.NextProtos, "h2", "http/1.1", "acme-tls/1")
	mux := http.NewServeMux()
	mux.Handle(challengePathPrefix, prov.HTTPChallengeHandler())
	mux.Handle("/", redirectHandlerWithOptions(hostFromAddr(httpsAddr), prov.HTTPChallengeHandler(), handler, redirectOptions))

	errCh := make(chan error, 4)
	makeServers := func(timeouts HTTPTimeouts) []*http.Server {
		httpVirtual := httpBroker.NewListener()
		httpsVirtual := httpsBroker.NewListener()
		httpServer := &http.Server{
			Addr: httpAddr, Handler: mux,
			ReadHeaderTimeout: timeouts.ReadHeader, IdleTimeout: timeouts.Idle,
		}
		httpsServer := &http.Server{
			Addr: httpsAddr, Handler: handler, TLSConfig: tlsCfg,
			ReadHeaderTimeout: timeouts.ReadHeader, IdleTimeout: timeouts.Idle,
		}
		go serveOn(httpServer, httpVirtual, nil, errCh)
		go serveOn(httpsServer, httpsVirtual, tls.NewListener(httpsVirtual, tlsCfg), errCh)
		httpBroker.Switch(httpVirtual)
		httpsBroker.Switch(httpsVirtual)
		return []*http.Server{httpServer, httpsServer}
	}

	activeServers := makeServers(initial)
	if ready != nil {
		close(ready)
	}
	draining := make(map[chan struct{}]struct{})
	var drainingMu sync.Mutex
	waitForDraining := func() {
		drainingMu.Lock()
		pending := make([]chan struct{}, 0, len(draining))
		for done := range draining {
			pending = append(pending, done)
		}
		drainingMu.Unlock()
		for _, done := range pending {
			<-done
		}
	}
	for {
		select {
		case <-ctx.Done():
			shutdown(activeServers...)
			waitForDraining()
			_ = httpBroker.Close()
			_ = httpsBroker.Close()
			return nil
		case nextTimeouts, ok := <-updates:
			if !ok {
				updates = nil
				continue
			}
			if nextTimeouts.Read <= 0 || nextTimeouts.Write <= 0 || nextTimeouts.Idle <= 0 {
				continue
			}
			previous := activeServers
			activeServers = makeServers(nextTimeouts)
			done := make(chan struct{})
			drainingMu.Lock()
			draining[done] = struct{}{}
			drainingMu.Unlock()
			go func() {
				shutdown(previous...)
				drainingMu.Lock()
				close(done)
				delete(draining, done)
				drainingMu.Unlock()
			}()
		case err := <-errCh:
			shutdown(activeServers...)
			waitForDraining()
			_ = httpBroker.Close()
			_ = httpsBroker.Close()
			return err
		}
	}
}

// ServeTLSOnListenerWithTimeoutUpdates serves HTTPS on one caller-bound
// listener, which is used when SSL is enabled for a single configured port.
func ServeTLSOnListenerWithTimeoutUpdates(ctx context.Context, addr string, listener net.Listener, handler http.Handler, prov *Provisioner, initial HTTPTimeouts, updates <-chan HTTPTimeouts, ready chan<- struct{}) error {
	if prov == nil {
		return errors.New("ssl: single HTTPS listener requires a Provisioner")
	}
	if ctx == nil {
		return errors.New("ssl: single HTTPS listener requires a context")
	}
	if listener == nil {
		return errors.New("ssl: single HTTPS listener requires a bound listener")
	}
	if initial.Read <= 0 || initial.Write <= 0 || initial.Idle <= 0 {
		initial = HTTPTimeouts{Read: 30 * time.Second, Write: 30 * time.Second, Idle: 120 * time.Second}
	}
	if initial.ReadHeader <= 0 {
		initial.ReadHeader = 10 * time.Second
	}
	if initial.Stall <= 0 {
		initial.Stall = 60 * time.Second
	}
	broker := newReloadListener(listener)
	tlsConfig := DefaultTLSConfig()
	tlsConfig.GetCertificate = prov.GetCertificate
	tlsConfig.NextProtos = append(tlsConfig.NextProtos, "h2", "http/1.1", "acme-tls/1")
	errCh := make(chan error, 2)
	makeServer := func(timeouts HTTPTimeouts) *http.Server {
		virtual := broker.NewListener()
		server := &http.Server{
			Addr: addr, Handler: handler, TLSConfig: tlsConfig,
			ReadHeaderTimeout: timeouts.ReadHeader, IdleTimeout: timeouts.Idle,
		}
		go serveOn(server, virtual, tls.NewListener(virtual, tlsConfig), errCh)
		broker.Switch(virtual)
		return server
	}
	active := makeServer(initial)
	if ready != nil {
		close(ready)
	}
	for {
		select {
		case <-ctx.Done():
			shutdown(active)
			_ = broker.Close()
			return nil
		case next, ok := <-updates:
			if !ok {
				updates = nil
				continue
			}
			if next.Read <= 0 || next.Write <= 0 || next.Idle <= 0 {
				continue
			}
			previous := active
			active = makeServer(next)
			shutdown(previous)
		case err := <-errCh:
			shutdown(active)
			_ = broker.Close()
			return err
		}
	}
}

func serveOn(server *http.Server, virtual *reloadListener, listener net.Listener, errCh chan<- error) {
	if listener == nil {
		listener = virtual
	}
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		select {
		case errCh <- fmt.Errorf("listener %s: %w", server.Addr, err):
		default:
		}
	}
}

func shutdown(servers ...*http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, server := range servers {
		_ = server.Shutdown(ctx)
	}
}

// redirectHandler creates the basic HTTPS redirect used by direct unit tests.
func redirectHandler(httpsHost string) http.Handler {
	return redirectHandlerWithOptions(httpsHost, http.NotFoundHandler(), http.NotFoundHandler(), HTTPRedirectOptions{})
}

func redirectHandlerWithOptions(httpsHost string, challengeHandler, plainHandler http.Handler, options HTTPRedirectOptions) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, challengePathPrefix) {
			challengeHandler.ServeHTTP(w, r)
			return
		}
		if remoteHost, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			if ip := net.ParseIP(remoteHost); ip != nil && ip.IsLoopback() {
				plainHandler.ServeHTTP(w, r)
				return
			}
		}
		if options.ServePlain != nil && options.ServePlain(r) {
			plainHandler.ServeHTTP(w, r)
			return
		}
		host := ""
		if options.ResolveHost != nil {
			host = options.ResolveHost(r)
		}
		if host == "" {
			host = httpsHost
		}
		parsedHost := net.ParseIP(strings.Trim(host, "[]"))
		if host == "" || (parsedHost != nil && (parsedHost.IsUnspecified() || parsedHost.IsLoopback())) {
			message := "HTTPS host is unavailable"
			if options.UnavailableHostMessage != nil {
				message = options.UnavailableHostMessage(r)
			}
			http.Error(w, message, http.StatusServiceUnavailable)
			return
		}
		if options.HTTPSPort != "" && options.HTTPSPort != "443" {
			host = net.JoinHostPort(strings.Trim(host, "[]"), options.HTTPSPort)
		}
		location := "https://" + host + r.URL.RequestURI()
		http.Redirect(w, r, location, http.StatusPermanentRedirect)
	})
}

func portFromAddr(address string) string {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return ""
	}
	return port
}

func hostFromAddr(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	return host
}

// loopbackBindFallback returns true when binding the privileged port at addr
// failed with permission denied; callers can use it to surface a friendlier
// error message (PART 25 covers privilege drop / setcap guidance).
func loopbackBindFallback(err error) bool {
	if err == nil {
		return false
	}
	var nErr *net.OpError
	if errors.As(err, &nErr) {
		return strings.Contains(nErr.Error(), "permission denied")
	}
	return false
}

// Compile-time guarantee that the redirect handler is an http.Handler.
var _ http.Handler = redirectHandler("example.com")

// Compile-time use of the helpers; some are exported for tests in the
// future and we want vet to keep them honest now.
var (
	_ = loopbackBindFallback
	_ = tls.VersionTLS12
)
