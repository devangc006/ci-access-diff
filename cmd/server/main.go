package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/devangc006/ci-access-diff/internal/githubclient"
	"github.com/devangc006/ci-access-diff/internal/metrics"
	"github.com/devangc006/ci-access-diff/internal/rules"
	"github.com/devangc006/ci-access-diff/internal/store"
	"github.com/devangc006/ci-access-diff/internal/webhook"
)

type config struct {
	appID             int64
	privateKey        []byte
	webhookSecret     []byte
	port              string
	failOn            string
	queueSize         int
	workers           int
	perInstallWorkers int
	jobTimeout        time.Duration
	sqlitePath        string
	apiBaseURL        string
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(logger); err != nil {
		logger.Error("server exited with error", "err", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	db, err := store.Open(ctx, cfg.sqlitePath)
	if err != nil {
		return fmt.Errorf("open SQLite store: %w", err)
	}
	defer func() { _ = db.Close() }()

	if expired, err := db.ExpireBlobs(ctx, 7*24*time.Hour); err == nil && expired > 0 {
		logger.Info("expired cached blobs", "count", expired)
	}

	m := metrics.New()
	factory := githubclient.NewAppClientFactory(cfg.appID, cfg.privateKey, http.DefaultTransport, cfg.apiBaseURL)
	factory.SetStore(db)
	factory.SetMetrics(m)

	analyzer := &githubclient.Analyzer{
		Factory:  factory,
		Registry: rules.DefaultRegistry(),
		FailOn:   cfg.failOn,
		Store:    db,
	}

	queue := webhook.NewQueue(
		cfg.queueSize,
		analyzer.ProcessJob,
		logger,
		webhook.WithStore(db),
		webhook.WithMetrics(m),
		webhook.WithPerInstallLimit(cfg.perInstallWorkers),
		webhook.WithJobTimeout(cfg.jobTimeout),
	)
	queue.Start(ctx, cfg.workers)

	// Resume pending jobs persisted before a restart without re-inserting.
	if pending, err := db.PendingJobs(ctx, cfg.queueSize); err == nil {
		for _, rec := range pending {
			_ = queue.EnqueueExisting(webhook.Job{
				DeliveryID:     rec.DeliveryID,
				InstallationID: rec.InstallationID,
				Owner:          rec.Owner,
				Repo:           rec.Repo,
				PRNumber:       rec.PRNumber,
				BaseSHA:        rec.BaseSHA,
				HeadSHA:        rec.HeadSHA,
				Action:         rec.Action,
			})
		}
	}

	whHandler := webhook.NewHandler(cfg.webhookSecret, queue)
	whHandler.SetUninstallHandler(func(installationID int64) error {
		logger.Info("purging uninstalled installation data", "installation_id", installationID)
		return db.DeleteInstallation(context.Background(), installationID)
	})

	mux := http.NewServeMux()
	mux.Handle("/webhook", whHandler)
	mux.Handle("/metrics", m)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	srv := &http.Server{
		Addr:              ":" + cfg.port,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("starting CI Access Diff server",
			"addr", srv.Addr,
			"fail_on", cfg.failOn,
			"workers", cfg.workers,
			"per_install_workers", cfg.perInstallWorkers,
			"sqlite_path", cfg.sqlitePath,
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		stop()
		queue.Wait()
		return err
	case <-ctx.Done():
		logger.Info("shutting down server")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("HTTP shutdown error", "err", err)
		}
		queue.Wait()
		return nil
	}
}

func loadConfig() (config, error) {
	rawAppID := strings.TrimSpace(os.Getenv("GITHUB_APP_ID"))
	if rawAppID == "" {
		return config{}, fmt.Errorf("GITHUB_APP_ID is required")
	}
	appID, err := strconv.ParseInt(rawAppID, 10, 64)
	if err != nil || appID <= 0 {
		return config{}, fmt.Errorf("invalid GITHUB_APP_ID %q", rawAppID)
	}

	privKey, err := loadPrivateKey()
	if err != nil {
		return config{}, err
	}

	secret := os.Getenv("GITHUB_WEBHOOK_SECRET")
	if secret == "" {
		return config{}, fmt.Errorf("GITHUB_WEBHOOK_SECRET is required")
	}

	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "8080"
	}

	failOn := strings.ToLower(strings.TrimSpace(os.Getenv("FAIL_ON")))
	if failOn == "" {
		failOn = "high"
	}
	switch failOn {
	case "high", "medium", "low", "info", "none":
	default:
		return config{}, fmt.Errorf("invalid FAIL_ON %q (expected high, medium, low, info, or none)", failOn)
	}

	sqlitePath := strings.TrimSpace(os.Getenv("SQLITE_PATH"))
	if sqlitePath == "" {
		sqlitePath = "ci-access-diff.db"
	}

	return config{
		appID:             appID,
		privateKey:        privKey,
		webhookSecret:     []byte(secret),
		port:              port,
		failOn:            failOn,
		queueSize:         envInt("QUEUE_SIZE", 64),
		workers:           envInt("WORKERS", 2),
		perInstallWorkers: envInt("PER_INSTALL_WORKERS", 2),
		jobTimeout:        time.Duration(envInt("JOB_TIMEOUT_SECONDS", 60)) * time.Second,
		sqlitePath:        sqlitePath,
		apiBaseURL:        strings.TrimSpace(os.Getenv("GITHUB_API_BASE_URL")),
	}, nil
}

func loadPrivateKey() ([]byte, error) {
	if raw := os.Getenv("GITHUB_PRIVATE_KEY"); raw != "" {
		return []byte(raw), nil
	}
	path := strings.TrimSpace(os.Getenv("GITHUB_PRIVATE_KEY_PATH"))
	if path == "" {
		return nil, fmt.Errorf("GITHUB_PRIVATE_KEY or GITHUB_PRIVATE_KEY_PATH is required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read GITHUB_PRIVATE_KEY_PATH: %w", err)
	}
	return data, nil
}

func envInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}
