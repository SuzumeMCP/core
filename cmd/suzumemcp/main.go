// Command suzumemcp is the single SuzumeMCP server binary.
//
// Subcommands (docs/suzumemcp-server-implementation-plan.md §1.4):
//
//	serve    apply migrations, load and verify the master key and server keys,
//	         then start the HTTP server and the local Console socket
//	migrate  apply pending database migrations
//	init     explicitly generate the master key and initial server keys (once)
//	version  print version information
//	doctor   check configuration, data directory, keys and permissions
//
// PR-02 wired the --config flag and configuration loading (flag > environment
// > file > default; failures are CO_CFG101 INVALID_CONFIG). PR-03 implements
// migrate, init and the preflight of serve (SQLite store, embedded migrations,
// KEK loading, key decryption and verification). PR-09 makes serve listen on
// the local Console Unix domain socket (console.sock, mode 0600, SO_PEERCRED)
// and implements doctor (configuration, data directory, keys, database and
// console socket permission/owner checks). PR-E1 wires all nine HTTP entry
// surfaces (discovery, oauth, console, nodev0, api, board, share, dav, mcp)
// into one httpapi.Router served on the TCP listener of [server] listen next
// to the Console socket; both shut down gracefully on SIGINT/SIGTERM.
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/authz"
	"github.com/SuzumeMCP/server/internal/board"
	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/consoleipc"
	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/events"
	"github.com/SuzumeMCP/server/internal/files"
	"github.com/SuzumeMCP/server/internal/guardrails"
	"github.com/SuzumeMCP/server/internal/guides"
	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/nodes"
	"github.com/SuzumeMCP/server/internal/oauth"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/principals"
	"github.com/SuzumeMCP/server/internal/store"
)

// Build metadata, injected with
//
//	go build -ldflags "-X main.version=<v> -X main.commit=<c>" ./cmd/suzumemcp
var (
	version = "dev"
	commit  = "none"
)

const appName = "SuzumeMCP"

// opTimeout bounds each subcommand's database and key work in the PR-03
// skeleton (the real server context will live for the process lifetime).
const opTimeout = 60 * time.Second

// versionLine is the exact output of "suzumemcp version".
func versionLine() string {
	return fmt.Sprintf("name=%s version=%s commit=%s go=%s", appName, version, commit, runtime.Version())
}

const usage = `SuzumeMCP server

Usage:
  suzumemcp [flags] <command>

Commands:
  serve     Start the SuzumeMCP server (HTTP entry points and Console socket)
  migrate   Apply pending database migrations
  init      Generate the master key and initial server keys (explicit one-time setup)
  version   Print version information
  doctor    Check configuration, data directory, keys and permissions

Flags:
  --config PATH            Path to config.toml (default /etc/suzumemcp/config.toml; env SUZUMEMCP_CONFIG)
  --public-url URL         Override public_url (https://host, no trailing slash)
  --data-dir DIR           Override data_dir
  --master-key-path PATH   Override master_key_path
  --socket PATH            Override console.socket_path (default /run/suzumemcp/console.sock)
  --experimental-enabled   Turn on the experimental.enabled master switch (use =false to turn off)
  -h, --help               Show this help

Run "suzumemcp help" for this help.
`

// knownSubcommands is the closed set of subcommands in the §1.4 command
// skeleton with the PR that lands each one.
var knownSubcommands = map[string]string{
	"serve":   "PR-09",
	"migrate": "PR-03",
	"init":    "PR-03",
	"doctor":  "PR-09",
}

type cliArgs struct {
	help         bool
	configPath   string
	overrides    map[string]string
	unknownFlags []string
	positional   []string
}

// parseArgs extracts the global flags. Recognized flags may appear before or
// after the subcommand. Tokens that are not flags become positional arguments.
func parseArgs(args []string) (*cliArgs, error) {
	out := &cliArgs{overrides: map[string]string{}}
	valueFlags := map[string]string{
		"config":          "configPath",
		"public-url":      "public_url",
		"data-dir":        "data_dir",
		"master-key-path": "master_key_path",
		"socket":          "console.socket_path",
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			out.positional = append(out.positional, args[i+1:]...)
			break
		}
		if a == "-h" || a == "--help" {
			out.help = true
			continue
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			out.positional = append(out.positional, a)
			continue
		}
		name := strings.TrimLeft(a, "-")
		value := ""
		hasValue := false
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			value, hasValue = name[eq+1:], true
			name = name[:eq]
		}
		if name == "help" {
			out.help = true
			continue
		}
		if name == "experimental-enabled" {
			if hasValue {
				out.overrides["experimental.enabled"] = value
			} else {
				out.overrides["experimental.enabled"] = "true"
			}
			continue
		}
		if target, ok := valueFlags[name]; ok {
			if !hasValue {
				if i+1 >= len(args) {
					return nil, fmt.Errorf("flag --%s requires a value", name)
				}
				i++
				value = args[i]
			}
			if target == "configPath" {
				out.configPath = value
			} else {
				out.overrides[target] = value
			}
			continue
		}
		out.unknownFlags = append(out.unknownFlags, a)
	}
	return out, nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command line with a signal-aware context (serve stops on
// SIGINT/SIGTERM) and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runCommand(ctx, args, stdout, stderr, nil)
}

// runCommand executes the command line. ctx bounds long-running commands
// (serve); onServeReady is called with the listening endpoints once serve is
// accepting requests (tests use it to drive and cancel the server).
func runCommand(ctx context.Context, args []string, stdout, stderr io.Writer, onServeReady func(serveReady)) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	parsed, err := parseArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "suzumemcp: %v\n\n", err)
		fmt.Fprint(stderr, usage)
		return 2
	}
	if parsed.help {
		fmt.Fprint(stdout, usage)
		return 0
	}
	if len(parsed.positional) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd := parsed.positional[0]
	switch cmd {
	case "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "version":
		fmt.Fprintln(stdout, versionLine())
		return 0
	}
	if pr, ok := knownSubcommands[cmd]; ok {
		if len(parsed.unknownFlags) > 0 {
			fmt.Fprintf(stderr, "suzumemcp: unknown flag %q\n\n", parsed.unknownFlags[0])
			fmt.Fprint(stderr, usage)
			return 2
		}
		// Validate configuration before doing anything else. On failure the
		// typed CO_CFG101 message is printed (it never carries configured
		// values) and the process exits non-zero.
		cfg, cerr := config.Load(config.Options{
			ConfigPath: parsed.configPath,
			Flags:      parsed.overrides,
			LookupEnv:  os.LookupEnv,
		})
		if cerr != nil {
			fmt.Fprintf(stderr, "suzumemcp: %v\n", cerr)
			return 1
		}
		switch cmd {
		case "migrate":
			return runMigrate(cfg, stdout, stderr)
		case "init":
			return runInit(cfg, stdout, stderr)
		case "serve":
			return runServeContext(ctx, cfg, stdout, stderr, onServeReady)
		case "doctor":
			return runDoctor(cfg, stdout, stderr)
		default:
			fmt.Fprintf(stderr, "suzumemcp: %s is not implemented yet (planned in %s)\n", cmd, pr)
			return 1
		}
	}
	fmt.Fprintf(stderr, "suzumemcp: unknown command %q\n\n", cmd)
	fmt.Fprint(stderr, usage)
	return 2
}

// fail prints a subcommand error to stderr (never to stdout) and returns 1.
func fail(stderr io.Writer, cmd string, err error) int {
	fmt.Fprintf(stderr, "suzumemcp: %s: %v\n", cmd, err)
	return 1
}

// runMigrate applies every pending embedded migration to <data_dir>/suzumemcp.db.
func runMigrate(cfg *config.Config, stdout, stderr io.Writer) int {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	st, err := store.Open(cfg.DataDir, store.Options{})
	if err != nil {
		return fail(stderr, "migrate", err)
	}
	defer st.Close()
	res, err := st.Migrate(ctx)
	if err != nil {
		return fail(stderr, "migrate", err)
	}
	if len(res.Applied) == 0 {
		fmt.Fprintf(stdout, "schema up to date (version %d)\n", res.CurrentVersion)
	} else {
		for _, m := range res.Applied {
			fmt.Fprintf(stdout, "applied %04d_%s\n", m.Version, m.Name)
		}
		fmt.Fprintf(stdout, "migrated: version %d -> %d (%d applied)\n", res.PreviousVersion, res.CurrentVersion, len(res.Applied))
		if res.BackupPath != "" {
			fmt.Fprintf(stdout, "backup: %s\n", res.BackupPath)
		}
	}
	if cerr := st.Close(); cerr != nil {
		return fail(stderr, "migrate", cerr)
	}
	return 0
}

// runInit applies migrations and, exactly once, creates the master key file
// (when absent; 0600), the three server keys (snp_server_ed25519,
// snp_server_p256, e2ee_p256) and the four server secrets. When server key
// material already exists it fails without modifying a single row or the
// master key file.
func runInit(cfg *config.Config, stdout, stderr io.Writer) int {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	st, err := store.Open(cfg.DataDir, store.Options{})
	if err != nil {
		return fail(stderr, "init", err)
	}
	defer st.Close()
	mig, err := st.Migrate(ctx)
	if err != nil {
		return fail(stderr, "init", err)
	}
	if len(mig.Applied) > 0 {
		fmt.Fprintf(stdout, "applied %d migration(s); schema version %d\n", len(mig.Applied), mig.CurrentVersion)
		if mig.BackupPath != "" {
			fmt.Fprintf(stdout, "backup: %s\n", mig.BackupPath)
		}
	}

	// Refuse a second init before touching the master key: if key material
	// already exists, init must not create or replace a KEK either.
	initialized, err := st.HasServerKeyMaterial(ctx)
	if err != nil {
		return fail(stderr, "init", err)
	}
	if initialized {
		return fail(stderr, "init", &store.Error{
			Kind:   store.KindConflict,
			Detail: "server keys or secrets already exist; init runs only once and leaves existing rows and the master key untouched",
		})
	}

	kek, created, err := crypto.LoadOrCreateKEK(crypto.KEKOptions{
		Path:      cfg.MasterKeyPath,
		LookupEnv: os.LookupEnv,
	})
	if err != nil {
		return fail(stderr, "init", err)
	}
	defer kek.Zero()
	if created {
		fmt.Fprintf(stdout, "master key created: %s\n", cfg.MasterKeyPath)
	} else {
		fmt.Fprintf(stdout, "master key loaded: %s\n", cfg.MasterKeyPath)
	}

	clock := platform.RealClock{}
	rec := audit.NewRecorder(clock)
	var res store.InitKeysResult
	audited := 0
	err = st.WithImmediateTx(ctx, func(tx *store.Tx) error {
		r, ierr := tx.InitKeysAndSecrets(ctx, kek, clock.Now())
		if ierr != nil {
			return ierr
		}
		res = r
		for _, k := range r.Keys {
			if _, aerr := rec.Record(ctx, tx, audit.Entry{
				ActorType:  audit.ActorCLI,
				Action:     audit.ActionServerKeyCreated,
				TargetType: "server_key",
				TargetID:   k.KeyID,
				Outcome:    audit.OutcomeSuccess,
				Detail: map[string]any{
					"purpose":     k.Purpose,
					"alg":         k.Alg,
					"kek_version": k.KEKVersion,
				},
			}); aerr != nil {
				return aerr
			}
			audited++
		}
		return nil
	})
	if err != nil {
		return fail(stderr, "init", err)
	}
	for _, k := range res.Keys {
		fmt.Fprintf(stdout, "created server key: %s %s %s\n", k.Purpose, k.Alg, k.KeyID)
	}
	// Only the fixed secret names are printed; secret values never leave the store.
	fmt.Fprintf(stdout, "created server secrets: %s\n", strings.Join(crypto.ServerSecretNames, ", "))
	fmt.Fprintf(stdout, "audit: recorded %d %s event(s)\n", audited, audit.ActionServerKeyCreated)
	if cerr := st.Close(); cerr != nil {
		return fail(stderr, "init", cerr)
	}
	return 0
}

// runServeContext runs the startup preflight: migrate, load the master key
// (never creating one), decrypt and verify every active server key and the
// server secrets. A missing master key, a missing init or one tampered byte
// fails with a non-zero exit and never regenerates anything. When the
// preflight passes, it builds the services, listens on the local Console Unix
// domain socket (console.sock, mode 0600, SO_PEERCRED) and on the TCP listener
// of [server] listen (all nine HTTP entry surfaces behind one httpapi.Router),
// and serves until ctx is canceled; both listeners then shut down gracefully
// and the socket file is removed.
func runServeContext(ctx context.Context, cfg *config.Config, stdout, stderr io.Writer, onReady func(serveReady)) int {
	bootCtx, cancelBoot := context.WithTimeout(ctx, opTimeout)
	defer cancelBoot()
	st, err := store.Open(cfg.DataDir, store.Options{})
	if err != nil {
		return fail(stderr, "serve", err)
	}
	defer st.Close()
	if _, err := st.Migrate(bootCtx); err != nil {
		return fail(stderr, "serve", err)
	}
	kek, err := crypto.LoadKEK(crypto.KEKOptions{
		Path:      cfg.MasterKeyPath,
		LookupEnv: os.LookupEnv,
	})
	if err != nil {
		return fail(stderr, "serve", err)
	}
	defer kek.Zero()
	keys, err := st.LoadAndVerifyKeys(bootCtx, kek)
	if err != nil {
		return fail(stderr, "serve", err)
	}
	secrets, err := st.LoadAndVerifySecrets(bootCtx, kek)
	if err != nil {
		return fail(stderr, "serve", err)
	}
	defer func() {
		for _, v := range secrets.Values {
			clear(v)
		}
	}()
	fmt.Fprintf(stdout, "serve preflight ok: snp_server_ed25519=%s snp_server_p256=%s e2ee_p256=%s server_secrets=%d\n",
		keys.SNPServerEd25519.KeyID, keys.SNPServerP256.KeyID, keys.E2EEP256.KeyID, len(secrets.Values))

	clock := platform.RealClock{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	// PR-10 startup gate (fail-closed): verify the embedded SNP v0.2.0 signed
	// bundle (syncing snp_kill_switch / snp_bundle_state, refusing downgrades)
	// and load the active snp_server_p256 key from server_keys (never
	// generating one). An unverifiable bundle, a revoked release key, a
	// missing signing key or an undecryptable signing key stops serve here.
	nodeSvc, err := nodes.NewService(nodes.Options{
		Store:      st,
		Clock:      clock,
		KEK:        kek,
		ServerKeys: keys,
	})
	if err != nil {
		return fail(stderr, "serve", err)
	}
	fmt.Fprintf(stdout, "snp bundle verified: protocol=%s bundle=%s disabled=%d\n",
		nodeSvc.Bundle().ProtocolVersionString(), nodeSvc.Bundle().BundleSHA256, len(nodeSvc.Disabled()))
	oauthSvc, err := oauth.NewService(oauth.Options{
		Store:  st,
		Config: cfg,
		Clock:  clock,
		Secrets: oauth.Secrets{
			CodeHMAC:      secrets.Values["oauth_code_hmac"],
			DPoPNonceHMAC: secrets.Values["dpop_nonce_hmac"],
		},
		Logger: logger,
	})
	if err != nil {
		return fail(stderr, "serve", err)
	}
	consoleSvc, err := consoleauth.NewService(consoleauth.Options{
		Store:      st,
		Config:     cfg,
		Clock:      clock,
		KEK:        kek,
		IPHashSalt: secrets.Values["ip_hash_salt"],
		Logger:     logger,
	})
	if err != nil {
		return fail(stderr, "serve", err)
	}
	prSvc := principals.NewService(st, clock)
	// PR-11: single authorization engine plus the guardrails and guides
	// domain services the Console administration API uses.
	authzEngine := authz.New(st, clock)
	guardrailSvc := guardrails.New(st, clock, nil)
	guideSvc := guides.New(st, clock, nil)
	// PR-14: event registry (seq / stream_epoch / long-poll / SSE hub). It is
	// built before the job queue so jobs.Service can publish job.finished
	// inside the same transaction as a terminal transition (PR-E3).
	eventsSvc, err := events.New(events.Options{
		Store: st, Clock: clock, Logger: logger,
		Retention: func(ctx context.Context) (int, int64) {
			v, e := guardrailSvc.GetSettings(ctx)
			if e != nil {
				return 0, 0
			}
			return v.Settings.EventsRetention.MaxCount, v.Settings.EventsRetention.MaxAgeSec
		},
	})
	if err != nil {
		return fail(stderr, "serve", err)
	}
	// PR-12: the single job queue service (Enqueue is the only way to insert a
	// job; delivery-time re-evaluation runs on the same authz engine).
	jobSvc, err := jobs.New(jobs.Options{Store: st, Clock: clock, Authz: authzEngine, Events: eventsSvc})
	if err != nil {
		return fail(stderr, "serve", err)
	}
	// PR-13: virtual POSIX FS / CAS / share links / multipart uploads.
	// PR-E5 (audit D-10): production wires no live NodeFS bridge. The /dav/
	// Node mounts therefore use the spec v0.1 §2.7 offline fallback (declared
	// mounts are listed, contents stay empty, direct node reads answer 503
	// SV_SYS901); serve.go logs the policy and internal/files/dav.go keeps
	// NodeFS as the extension point for a future SNP job-based bridge.
	filesSvc, err := files.New(files.Options{
		Store:        st,
		Clock:        clock,
		Authz:        authzEngine,
		Config:       cfg,
		IPHashSalt:   secrets.Values["ip_hash_salt"],
		Trust:        cfg.ProxyTrust(),
		UploadTTLSec: 0,
		NodeFS:       nil,
	})
	if err != nil {
		return fail(stderr, "serve", err)
	}
	boardSvc, err := board.New(board.Options{
		Store: st, Clock: clock, Events: eventsSvc, Authz: authzEngine, Logger: logger,
	})
	if err != nil {
		return fail(stderr, "serve", err)
	}
	auditor := audit.NewRecorder(clock)
	app, err := core.New(core.Options{
		OAuth:       oauthSvc,
		Principals:  prSvc,
		ConsoleAuth: consoleSvc,
		Auditor:     auditor,
		Clock:       clock,
		Logger:      logger,
		Guardrails:  guardrailSvc,
		Guides:      guideSvc,
		Nodes:       nodeSvc,
		Authz:       authzEngine,
		Store:       st,
		Jobs:        jobSvc,
		Files:       filesSvc,
		Events:      eventsSvc,
		Board:       boardSvc,
		KEK:         kek,
	})
	if err != nil {
		return fail(stderr, "serve", err)
	}
	// PR-E1: one router carries the §1.6 middleware chain and all nine HTTP
	// entry surfaces; the Console socket and the TCP HTTP listener share the
	// same core.App and shut down gracefully together.
	router, err := buildServeRouter(cfg, clock, logger, serveServices{
		Nodes:      nodeSvc,
		Jobs:       jobSvc,
		OAuth:      oauthSvc,
		Console:    consoleSvc,
		Principals: prSvc,
		Auditor:    auditor,
		Core:       app,
	})
	if err != nil {
		return fail(stderr, "serve", err)
	}
	httpSrv := newServeHTTPServer(router, logger)
	socketPath := cfg.Console.SocketPath
	if socketPath == "" {
		socketPath = consoleipc.DefaultSocketPath
	}
	// PR-14 retention cleanup and H-02 periodic sweep: every 60 s apply
	// settings.events_retention (delete old events, raise min_retained_seq,
	// rotate the epoch when the window expired in full) and run core.Sweep
	// (plan §2.4 TTL cleanup of uploads, screenshots, share hit windows, oauth,
	// console auth, rate counters, node pairings and jobs) while serve runs.
	go func() {
		t := time.NewTicker(60 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_, _ = eventsSvc.Prune(ctx)
				_, _ = app.Sweep(ctx)
			}
		}
	}()
	srv, err := consoleipc.Listen(consoleipc.Options{Path: socketPath, Core: app, Logger: logger})
	if err != nil {
		return fail(stderr, "serve", err)
	}
	httpLn, useTLS, err := listenHTTP(cfg)
	if err != nil {
		// Remove the console socket this run created before failing.
		_ = srv.Close()
		return fail(stderr, "serve", err)
	}
	fmt.Fprintf(stdout, "console socket listening: %s (mode 0600, dir 0750)\n", socketPath)
	if useTLS {
		fmt.Fprintf(stdout, "https listening: https://%s (TLS)\n", httpLn.Addr().String())
	} else {
		fmt.Fprintf(stdout, "http listening: http://%s (plaintext, reverse-proxy TLS termination)\n", httpLn.Addr().String())
	}
	if f, ok := stdout.(interface{ Sync() error }); ok {
		_ = f.Sync()
	}
	ready := serveReady{ConsoleSocket: socketPath, HTTPAddr: httpLn.Addr().String(), TLS: useTLS}
	if serr := serveHTTPAndConsole(ctx, httpSrv, httpLn, srv, onReady, ready); serr != nil {
		return fail(stderr, "serve", serr)
	}
	fmt.Fprintln(stdout, "serve stopped")
	return 0
}
