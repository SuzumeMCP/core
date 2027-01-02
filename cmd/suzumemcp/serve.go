package main

import (
	"context"
	"crypto/tls"
	stderrors "errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/consoleipc"
	"github.com/SuzumeMCP/server/internal/core"
	apientry "github.com/SuzumeMCP/server/internal/entry/api"
	boardentry "github.com/SuzumeMCP/server/internal/entry/board"
	consoleentry "github.com/SuzumeMCP/server/internal/entry/console"
	daventry "github.com/SuzumeMCP/server/internal/entry/dav"
	"github.com/SuzumeMCP/server/internal/entry/discovery"
	mcpentry "github.com/SuzumeMCP/server/internal/entry/mcp"
	nodev0entry "github.com/SuzumeMCP/server/internal/entry/nodev0"
	oauthentry "github.com/SuzumeMCP/server/internal/entry/oauth"
	shareentry "github.com/SuzumeMCP/server/internal/entry/share"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/nodes"
	"github.com/SuzumeMCP/server/internal/oauth"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/principals"
)

// serveReady reports the listening endpoints once serve is accepting
// requests. Tests use it to reach the actual bound address when
// [server] listen uses the ephemeral port 0 (127.0.0.1:0).
type serveReady struct {
	// ConsoleSocket is the path of the local Console Unix domain socket.
	ConsoleSocket string
	// HTTPAddr is the actual bound TCP address (host:port), for example
	// 127.0.0.1:41234 when the configured port is 0.
	HTTPAddr string
	// TLS reports whether the HTTP listener terminates TLS directly.
	TLS bool
}

// serveServices groups the domain services the HTTP entries share. Every
// service is built once by runServeContext from the same store, master key
// and server secrets, so the HTTP surface and the local Console socket run
// the same use cases (core.App).
type serveServices struct {
	Nodes      *nodes.Service
	Jobs       *jobs.Service
	OAuth      *oauth.Service
	Console    *consoleauth.Service
	Principals *principals.Service
	Auditor    *audit.Recorder
	Core       *core.App
}

// buildServeRouter assembles the single httpapi.Router with the middleware
// chain of implementation-plan §1.6 and registers all nine HTTP entry
// surfaces on it (PR-E1):
//
//	discovery  /.well-known/*, /profiles/*, /errors/*, /api/v0/meta
//	oauth      /oauth/* (5 routes)
//	console    /console/v0/*
//	nodev0     /node/v0/*
//	api        /api/v0/events, /api/v0/uploads*
//	board      /board/v0/*
//	share      /f/{token}
//	dav        /dav, /dav/{rest...}
//	mcp        /mcp
//
// The same LifecycleRegistry and Gate are given to the router (middleware 4
// and ProfileGate middleware 7) and to discovery, so the lifecycle headers,
// the 410 sunset refusal and the "enabled" flags of /.well-known/suzume-mcp
// can never disagree.
func buildServeRouter(cfg *config.Config, clock platform.Clock, logger *slog.Logger, svc serveServices) (*httpapi.Router, error) {
	if cfg == nil {
		cfg = config.Default()
	}
	if clock == nil {
		clock = platform.RealClock{}
	}
	if svc.Core == nil {
		return nil, stderrors.New("serve: core app is required")
	}
	lifecycle := discovery.DefaultLifecycle()
	gate := httpapi.NewGate(cfg.FeatureView(), nil)
	rt := httpapi.NewRouter(httpapi.Options{
		Config:             cfg,
		Clock:              clock,
		Logger:             logger,
		Lifecycle:          lifecycle,
		Gate:               gate,
		BoardSchemaVersion: svc.Core.BoardSchemaVersion,
	})

	// 1. discovery (/.well-known/*, /profiles/*, /errors/*, /api/v0/meta).
	if err := discovery.Register(rt, discovery.Options{
		Config:    cfg,
		Clock:     clock,
		Build:     discovery.BuildInfo{Version: version, Commit: commit},
		Lifecycle: lifecycle,
		Gate:      gate,
		Node: discovery.NodeDiscoveryHooks{
			Snapshot: func() discovery.NodeDiscoverySnapshot {
				return nodeDiscoverySnapshot(cfg, svc.Nodes)
			},
		},
	}); err != nil {
		return nil, fmt.Errorf("serve: register discovery: %w", err)
	}

	// 2. oauth (/oauth/*: register, authorize, authorize status, token, revoke).
	if err := oauthentry.Register(rt, oauthentry.Options{
		Config:  cfg,
		Clock:   clock,
		Logger:  logger,
		Service: svc.OAuth,
	}); err != nil {
		return nil, fmt.Errorf("serve: register oauth: %w", err)
	}

	// 3. console (/console/v0/*: Console session auth and administration API).
	if err := consoleentry.Register(rt, consoleentry.Options{
		Config:     cfg,
		Clock:      clock,
		Logger:     logger,
		Service:    svc.Console,
		OAuth:      svc.OAuth,
		Principals: svc.Principals,
		Auditor:    svc.Auditor,
		Core:       svc.Core,
	}); err != nil {
		return nil, fmt.Errorf("serve: register console: %w", err)
	}

	// 4. nodev0 (/node/v0/*: SNP pairing, keys, manifest, requests, events,
	// signed jobs and chunked content). ExpectedAuthority is the public_url
	// authority when configured; otherwise the request Host is used.
	if err := nodev0entry.Register(rt, nodev0entry.Options{
		Nodes:               svc.Nodes,
		Jobs:                svc.Jobs,
		Clock:               clock,
		Logger:              logger,
		ExpectedAuthority:   expectedAuthority(cfg.PublicURL),
		PreSignatureBodyMax: cfg.PreSignatureBodyMaxBytes,
	}); err != nil {
		return nil, fmt.Errorf("serve: register nodev0: %w", err)
	}

	// 5. api (/api/v0/events long-poll and /api/v0/uploads multipart uploads).
	if err := apientry.Register(rt, apientry.Options{
		Config: cfg,
		Clock:  clock,
		Logger: logger,
		Core:   svc.Core,
	}); err != nil {
		return nil, fmt.Errorf("serve: register api: %w", err)
	}

	// 6. board (/board/v0/*: schema, threads, posts, mail, attachments).
	if err := boardentry.Register(rt, boardentry.Options{
		Config: cfg,
		Clock:  clock,
		Logger: logger,
		Core:   svc.Core,
	}); err != nil {
		return nil, fmt.Errorf("serve: register board: %w", err)
	}

	// 7. share (GET /f/{token} URL sharing).
	if err := shareentry.Register(rt, shareentry.Options{
		Config: cfg,
		Clock:  clock,
		Logger: logger,
		Core:   svc.Core,
	}); err != nil {
		return nil, fmt.Errorf("serve: register share: %w", err)
	}

	// 8. dav (/dav and /dav/*: read-only WebDAV over the virtual tree).
	// PR-E5 (audit D-10): production ships no live NodeFS bridge, so the Node
	// mounts under /dav/nodes/<node_id>/... keep the spec v0.1 §2.7 offline
	// fallback: declared mounts are listed, their contents are empty and a
	// direct GET of a Node file answers 503 SV_SYS901 without waiting on a
	// Node. The policy is recorded explicitly at startup.
	if logger != nil {
		logger.Info("dav: node mount policy", "mode", davNodeMountsMode(svc.Core), "fallback", "offline-short-timeout-and-cache")
	}
	if err := daventry.Register(rt, daventry.Options{
		Config: cfg,
		Clock:  clock,
		Logger: logger,
		Core:   svc.Core,
	}); err != nil {
		return nil, fmt.Errorf("serve: register dav: %w", err)
	}

	// 9. mcp (/mcp: MCP Streamable HTTP).
	if err := mcpentry.Register(rt, mcpentry.Options{
		Config: cfg,
		Clock:  clock,
		Logger: logger,
		Core:   svc.Core,
	}); err != nil {
		return nil, fmt.Errorf("serve: register mcp: %w", err)
	}
	return rt, nil
}

// davNodeMountsMode names the /dav/nodes/<node_id>/... policy of the running
// server: "live" when a NodeFS bridge is installed on the files service and
// "offline" otherwise. Production builds core.App with files.Options.NodeFS
// nil (cmd/suzumemcp/main.go), which is the explicit offline fallback of
// PR-E5 (audit D-10) matching spec v0.1 §2.7.
func davNodeMountsMode(coreApp *core.App) string {
	if coreApp != nil && coreApp.Files() != nil && coreApp.Files().NodeFSConnected() {
		return "live"
	}
	return "offline"
}

// expectedAuthority extracts host[:port] from the normalized public_url, or
// returns "" when public_url is unset (the nodev0 entry then verifies SNP
// request signatures against the request Host).
func expectedAuthority(publicURL string) string {
	s := strings.TrimSpace(publicURL)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	return u.Host
}

// newServeHTTPServer wraps the router's middleware chain in the single TCP
// HTTP server. There is deliberately no ReadTimeout/WriteTimeout: SSE
// streams, the /api/v0/events long-poll and chunked uploads legitimately
// outlive fixed deadlines; the entries bound their own reads and writes.
func newServeHTTPServer(rt *httpapi.Router, logger *slog.Logger) *http.Server {
	srv := &http.Server{
		Handler:           rt.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	if logger != nil {
		srv.ErrorLog = slog.NewLogLogger(logger.Handler(), slog.LevelWarn)
	}
	return srv
}

// listenHTTP opens the configured TCP listener ([server] listen).
//   - Without tls_cert/tls_key it is a plaintext listener for a
//     TLS-terminating reverse proxy (the default: 127.0.0.1:8080).
//   - With both tls_cert and tls_key it terminates TLS directly; the
//     certificate is loaded before the socket opens so a bad or mismatched
//     pair fails serve without exposing a listener.
//   - Only one of tls_cert/tls_key is a configuration error (config.Load
//     already rejects it as CO_CFG101; this is defence in depth).
func listenHTTP(cfg *config.Config) (net.Listener, bool, error) {
	var tlsCfg *tls.Config
	if cfg.Server.TLSCert != "" || cfg.Server.TLSKey != "" {
		if cfg.Server.TLSCert == "" || cfg.Server.TLSKey == "" {
			return nil, false, stderrors.New("server.tls_cert and server.tls_key must both be set")
		}
		cert, cerr := tls.LoadX509KeyPair(cfg.Server.TLSCert, cfg.Server.TLSKey)
		if cerr != nil {
			return nil, false, fmt.Errorf("load TLS certificate: %w", cerr)
		}
		tlsCfg = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}
	}
	raw, lerr := net.Listen("tcp", cfg.Server.Listen)
	if lerr != nil {
		return nil, false, fmt.Errorf("listen %s: %w", cfg.Server.Listen, lerr)
	}
	if tlsCfg == nil {
		return raw, false, nil
	}
	return tls.NewListener(raw, tlsCfg), true, nil
}

// serveHTTPAndConsole runs the TCP HTTP server and the local Console socket
// concurrently until ctx is canceled, then gracefully shuts both down:
// http.Server.Shutdown (bounded to 5 s, with Close as the fallback so Serve
// always returns) and the console server's own Shutdown, which removes the
// socket file. onReady is called once both listeners are accepting.
func serveHTTPAndConsole(ctx context.Context, httpSrv *http.Server, httpLn net.Listener, consoleSrv *consoleipc.Server, onReady func(serveReady), ready serveReady) error {
	errCh := make(chan error, 2)
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	go func() { errCh <- consoleSrv.Serve(runCtx) }()
	go func() {
		err := httpSrv.Serve(httpLn)
		if stderrors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()

	if onReady != nil {
		onReady(ready)
	}

	var firstErr error
	remaining := 2
	select {
	case <-ctx.Done():
		// Graceful shutdown below; cancelRun also stops the console server,
		// which runs its own Shutdown and removes the socket file.
	case err := <-errCh:
		remaining = 1
		if err != nil {
			firstErr = fmt.Errorf("server stopped unexpectedly: %w", err)
		}
		cancelRun()
	}

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelShutdown()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil && !stderrors.Is(err, http.ErrServerClosed) {
		// The grace period expired (or the listener was already broken):
		// close the remaining connections so Serve returns and both
		// goroutines can be drained.
		_ = httpSrv.Close()
		if firstErr == nil {
			firstErr = fmt.Errorf("http shutdown: %w", err)
		}
	}
	for i := 0; i < remaining; i++ {
		if err := <-errCh; err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
