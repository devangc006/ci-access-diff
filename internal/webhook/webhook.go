package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const (
	// MaxPayloadBytes bounds webhook request bodies to prevent memory exhaustion.
	MaxPayloadBytes = 5 << 20 // 5 MiB

	headerEvent     = "X-GitHub-Event"
	headerSignature = "X-Hub-Signature-256"
	headerDelivery  = "X-GitHub-Delivery"
)

// Job represents a single pull request analysis request enqueued from a webhook.
type Job struct {
	DeliveryID     string
	InstallationID int64
	Owner          string
	Repo           string
	PRNumber       int
	BaseSHA        string
	HeadSHA        string
	Action         string
}

// Enqueuer accepts jobs for asynchronous processing.
type Enqueuer interface {
	Enqueue(job Job) bool
}

// UninstallHandler purges persisted data for a deleted GitHub App installation.
type UninstallHandler func(installationID int64) error

// Handler verifies GitHub webhook signatures and routes pull_request and installation events.
type Handler struct {
	secret      []byte
	enqueuer    Enqueuer
	onUninstall UninstallHandler
}

// NewHandler creates a webhook HTTP handler using the given HMAC secret and job enqueuer.
func NewHandler(secret []byte, enqueuer Enqueuer) *Handler {
	cp := make([]byte, len(secret))
	copy(cp, secret)
	return &Handler{
		secret:   cp,
		enqueuer: enqueuer,
	}
}

// SetUninstallHandler configures a callback invoked when an installation is deleted.
func (h *Handler) SetUninstallHandler(fn UninstallHandler) {
	h.onUninstall = fn
}

type pullRequestPayload struct {
	Action       string `json:"action"`
	Number       int    `json:"number"`
	Installation struct {
		ID int64 `json:"id"`
	} `json:"installation"`
	Repository struct {
		Name  string `json:"name"`
		Owner struct {
			Login string `json:"login"`
		} `json:"owner"`
	} `json:"repository"`
	PullRequest struct {
		Number int `json:"number"`
		Base   struct {
			SHA string `json:"sha"`
		} `json:"base"`
		Head struct {
			SHA string `json:"sha"`
		} `json:"head"`
	} `json:"pull_request"`
}

type installationPayload struct {
	Action       string `json:"action"`
	Installation struct {
		ID int64 `json:"id"`
	} `json:"installation"`
}

// ServeHTTP handles POST requests from GitHub webhooks.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if len(h.secret) == 0 {
		http.Error(w, "webhook secret not configured", http.StatusInternalServerError)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, MaxPayloadBytes+1))
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}
	if len(body) > MaxPayloadBytes {
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		return
	}

	if !VerifySignature(h.secret, body, r.Header.Get(headerSignature)) {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	event := r.Header.Get(headerEvent)
	switch event {
	case "installation":
		h.handleInstallation(w, body)
		return
	case "pull_request":
		h.handlePullRequest(w, r, body)
		return
	default:
		writeJSON(w, http.StatusOK, map[string]string{"status": "ignored", "reason": "event"})
		return
	}
}

func (h *Handler) handleInstallation(w http.ResponseWriter, body []byte) {
	var payload installationPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}
	if payload.Action != "deleted" {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ignored", "reason": "action"})
		return
	}
	if payload.Installation.ID <= 0 {
		http.Error(w, "missing installation.id", http.StatusBadRequest)
		return
	}
	if h.onUninstall != nil {
		if err := h.onUninstall(payload.Installation.ID); err != nil {
			http.Error(w, "failed deleting installation data", http.StatusInternalServerError)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) handlePullRequest(w http.ResponseWriter, r *http.Request, body []byte) {
	var payload pullRequestPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}

	switch payload.Action {
	case "opened", "synchronize", "reopened":
	default:
		writeJSON(w, http.StatusOK, map[string]string{"status": "ignored", "reason": "action"})
		return
	}

	prNumber := payload.PullRequest.Number
	if prNumber == 0 {
		prNumber = payload.Number
	}

	job := Job{
		DeliveryID:     r.Header.Get(headerDelivery),
		InstallationID: payload.Installation.ID,
		Owner:          payload.Repository.Owner.Login,
		Repo:           payload.Repository.Name,
		PRNumber:       prNumber,
		BaseSHA:        payload.PullRequest.Base.SHA,
		HeadSHA:        payload.PullRequest.Head.SHA,
		Action:         payload.Action,
	}

	if err := validateJob(job); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if !h.enqueuer.Enqueue(job) {
		http.Error(w, "queue full", http.StatusServiceUnavailable)
		return
	}

	writeJSON(w, http.StatusAccepted, map[string]string{"status": "queued"})
}

// VerifySignature checks GitHub's X-Hub-Signature-256 header using constant-time HMAC comparison.
func VerifySignature(secret, payload []byte, sigHeader string) bool {
	const prefix = "sha256="
	if !strings.HasPrefix(sigHeader, prefix) {
		return false
	}
	sigHex := strings.TrimPrefix(sigHeader, prefix)
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil || len(sigBytes) != sha256.Size {
		return false
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write(payload)
	expected := mac.Sum(nil)
	return hmac.Equal(expected, sigBytes)
}

func validateJob(j Job) error {
	switch {
	case j.InstallationID <= 0:
		return fmt.Errorf("missing installation.id")
	case j.Owner == "" || j.Repo == "":
		return fmt.Errorf("missing repository owner or name")
	case j.PRNumber <= 0:
		return fmt.Errorf("missing pull_request.number")
	case j.BaseSHA == "" || j.HeadSHA == "":
		return fmt.Errorf("missing pull_request base or head SHA")
	default:
		return nil
	}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
