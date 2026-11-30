// Command broker is the ZeroTrust MCP security broker. It reads its configuration from the environment
// (PROXY D16), wires the components (ARCHITECTURE §4) and serves MCP over Streamable HTTP or stdio.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aarush323/zscalerthon/internal/analysis"
	"github.com/aarush323/zscalerthon/internal/approve"
	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/config"
	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/identity"
	"github.com/aarush323/zscalerthon/internal/logging"
	"github.com/aarush323/zscalerthon/internal/policy"
	"github.com/aarush323/zscalerthon/internal/quarantine"
	"github.com/aarush323/zscalerthon/internal/session"
	"github.com/aarush323/zscalerthon/internal/telemetry"
	"github.com/aarush323/zscalerthon/internal/transport"
	"github.com/aarush323/zscalerthon/internal/upstream"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "broker:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	// TM-41 S2: key material must not be readable by the group or by other users. Check before anything loads a key,
	// so the error names the setting and the mode instead of a later, less specific failure.
	if err := config.CheckKeyModes(cfg.KeyFiles()); err != nil {
		return err
	}
	log := newLogger(cfg.Proxy.LogLevel)
	brokerID := cfg.Proxy.BrokerID
	if brokerID == "" {
		brokerID, _ = os.Hostname()
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	auditor, err := audit.Open(audit.WriterConfig{
		Path: cfg.Audit.Path, KeyPath: cfg.Audit.KeyPath, CheckpointDir: cfg.Audit.CheckpointDir,
		CheckpointRecords: cfg.Audit.CheckpointRecords, CheckpointInterval: cfg.Audit.CheckpointInterval,
		FlushRecords: cfg.Audit.FlushRecords, FlushWait: cfg.Audit.FlushWait, RotateBytes: cfg.Audit.RotateBytes,
		AnchorDir: cfg.Audit.AnchorDir, WitnessSock: cfg.Audit.WitnessSock, Format: cfg.Audit.Format,
		IncludeRedactedArgs: cfg.Audit.IncludeRedactedArgs, BrokerID: brokerID, Logger: log,
	})
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	defer func() { _ = auditor.Close(context.Background()) }()

	metrics := telemetry.NewMetrics()
	tracing, err := telemetry.NewTracing(telemetry.TraceConfig{Endpoint: cfg.Telemetry.TraceEndpoint, Encoding: cfg.Telemetry.TraceEncoding,
		Headers: cfg.Telemetry.TraceHeaders, Timeout: cfg.Telemetry.TraceTimeout, ServiceName: cfg.Telemetry.ServiceName, BrokerID: brokerID,
		Version: audit.DefaultProductVersion, Sampler: cfg.Telemetry.Sampler, SamplerArg: cfg.Telemetry.SamplerArg})
	if err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = tracing.Shutdown(sctx)
	}()
	if tracing.Tracer != nil {
		log.Info("tracing enabled", "otlp_endpoint", redactURL(cfg.Telemetry.TraceEndpoint), "sampler", cfg.Telemetry.Sampler)
	}

	onReload := func(rec core.PolicyReloadRecord) {
		result := "ok"
		if rec.Error != "" {
			result = "failed"
		}
		metrics.PolicyReload(result)
		if _, err := auditor.Append(context.Background(), core.AuditInput{Kind: core.KindPolicyReload, EventType: reloadEvent(rec), At: time.Now(), PolicyReload: &rec,
			PolicyVersion: rec.NewVersion, PolicyDigest: rec.NewDigest}); err != nil {
			metrics.AuditAppendFailed()
		}
	}
	store, rec, err := policy.NewStore(policy.StoreConfig{Path: cfg.Policy.Path, PubkeyPath: cfg.Policy.PubkeyPath,
		PollInterval: cfg.Policy.PollInterval, AllowUnsigned: cfg.Policy.AllowUnsigned, OnReload: onReload})
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	onReload(rec)
	go func() {
		if err := store.WatchSignals(ctx); err != nil && !errors.Is(err, context.Canceled) {
			log.Error("policy watch stopped", "err", err.Error())
		}
	}()

	verifier, err := identity.NewVerifierFromConfig(cfg.Identity)
	if err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	up, closeUp, err := newUpstream(cfg, log)
	if err != nil {
		return fmt.Errorf("upstream: %w", err)
	}
	defer closeUp()

	stack, err := analysis.Build(analysis.Config{ModelsDir: cfg.Detect.ModelsDir, ORTLibDir: cfg.Detect.ORTLibDir,
		ArtefactsDir: cfg.Detect.ArtefactsDir, TablesPath: cfg.Detect.DecideTablesPath, Detectors: cfg.Detect.Detectors}, log)
	if err != nil {
		return err
	}
	defer stack.Close()
	tables, det := stack.Tables, stack.Detect
	snap := store.Current()
	sessions := session.New(session.Params{TaintTTL: snap.Global.TaintTTL, UntrustedTTL: tables.UntrustedTTL.Duration,
		UntrustedCleanCalls: tables.UntrustedCleanCalls, PriorAlpha: tables.Trust.PriorAlpha, PriorBeta: tables.Trust.PriorBeta,
		Forget: tables.Trust.Forget}, time.Now)
	quar, err := quarantine.Open(cfg.Proxy.QuarantineDir, cfg.Proxy.QuarantineMaxBytes)
	if err != nil {
		return err
	}
	var approver gateway.Approver = approve.Deny{}
	if cfg.Proxy.Approver == "sandbox" {
		approver = approve.NewHTTP(cfg.Proxy.ApproverURL)
	}
	gw := gateway.New(gateway.Deps{
		Auth: verifier, Policy: store, Detect: det, Decide: decide.New(tables), Sessions: sessions, Audit: auditor,
		Upstream: up, Approver: approver, Quarantine: quar, Log: log, BrokerID: brokerID, CallTimeout: cfg.Proxy.CallTimeout,
		MaxInflight: cfg.Proxy.MaxInflight, MaxInflightPerAgent: cfg.Proxy.MaxInflightAgent,
		MaxSessions: cfg.Proxy.MaxSessions, MaxSessionsPerPrincipal: cfg.Proxy.MaxSessionsAgent,
		SessionIdleTTL:      cfg.Proxy.SessionIdleTTL,
		IncludeRedactedArgs: cfg.Audit.IncludeRedactedArgs,
		Artefacts:           stack.Digests, Tracer: tracing.Tracer, Metrics: metrics, Purify: cfg.Detect.Purify,
		UpstreamLabel: cfg.Policy.UpstreamLabel,
	})

	// PROXY D10, THREAT_MODEL TM-08: pin every definition before /readyz turns true, so no agent is served a tool
	// description, schema text or icon that was not scanned and pinned first.
	{
		ctx, cancel := context.WithTimeout(ctx, cfg.Proxy.CallTimeout)
		err := gw.PinStartup(ctx)
		cancel()
		if err != nil {
			log.Warn("startup pin fetch incomplete; the tools not pinned stay unusable", "err", err.Error())
		}
	}

	admin := transport.NewAdminServer(cfg.Proxy.AdminAddr, gw.Ready, metrics)
	go func() { _ = admin.ListenAndServe() }()
	defer func() { _ = admin.Close() }()

	if cfg.Proxy.Downstream == "stdio" {
		srv := transport.NewStdioServer(transport.StdioConfig{StaticToken: cfg.Proxy.AgentTokenFromEnv, Logger: log}, os.Stdin, os.Stdout, gw)
		return srv.Serve(ctx)
	}
	httpSrv := transport.NewHTTPServer(transport.HTTPConfig{
		ListenAddr: cfg.Proxy.ListenAddr, AllowedOrigins: cfg.Proxy.AllowedOrigins, AllowedHosts: cfg.Proxy.AllowedHosts,
		TokenExtractor: func(r *http.Request) (string, error) { return identity.ExtractBearer(r.Header.Get("Authorization")) },
		Logger:         log,
	}, gw).Server()
	// TLS is terminated here when a deployment supplies a certificate and key (PROXY D12). The key is one of the
	// files config.CheckKeyModes gated above.
	tlsEnabled := cfg.Proxy.TLSCertPath != "" && cfg.Proxy.TLSKeyPath != ""
	errc := make(chan error, 1)
	go func() {
		if tlsEnabled {
			errc <- httpSrv.ListenAndServeTLS(cfg.Proxy.TLSCertPath, cfg.Proxy.TLSKeyPath)
			return
		}
		errc <- httpSrv.ListenAndServe()
	}()
	log.Info("broker ready", "listen", cfg.Proxy.ListenAddr, "policy_version", snap.BundleVersion, "tls", tlsEnabled)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), cfg.Proxy.ShutdownGrace)
	defer cancel()
	return httpSrv.Shutdown(shutdown)
}

func newUpstream(cfg *config.Config, log *slog.Logger) (gateway.Upstream, func(), error) {
	if cfg.Proxy.UpstreamURL != "" {
		c, err := upstream.NewHTTPClient(upstream.HTTPConfig{URL: cfg.Proxy.UpstreamURL, TokenPath: cfg.Proxy.UpstreamTokenPath})
		if err != nil {
			return nil, nil, err
		}
		return c, c.CloseIdleConnections, nil
	}
	c, err := upstream.NewStdioClient(upstream.StdioConfig{Cmd: cfg.Proxy.UpstreamCmd, EnvPassthrough: cfg.Proxy.UpstreamEnvPass, Logger: log})
	if err != nil {
		return nil, nil, err
	}
	return c, func() { _ = c.Close() }, nil
}

// redactURL drops any userinfo and query from a URL before it is logged.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparseable)"
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	return u.String()
}

func reloadEvent(rec core.PolicyReloadRecord) string {
	switch {
	case rec.Error != "":
		return "policy_reload_failed"
	case rec.PrivilegeChange == "expanded":
		return "policy_privilege_expanded"
	}
	return "policy_reloaded"
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	return slog.New(logging.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: l})))
}
