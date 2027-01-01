package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type fakeEnqueuer struct {
	jobs []Job
	full bool
}

func (f *fakeEnqueuer) Enqueue(job Job) bool {
	if f.full {
		return false
	}
	f.jobs = append(f.jobs, job)
	return true
}

func sign(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func validPRPayload(action string) []byte {
	return []byte(`{
		"action": "` + action + `",
		"number": 42,
		"installation": {"id": 999},
		"repository": {
			"name": "ci-access-diff",
			"owner": {"login": "devangc006"}
		},
		"pull_request": {
			"number": 42,
			"base": {"sha": "1111111"},
			"head": {"sha": "2222222"}
		}
	}`)
}

func TestHandlerAcceptsValidPRWebhook(t *testing.T) {
	secret := []byte("top-secret")
	for _, action := range []string{"opened", "synchronize", "reopened"} {
		t.Run(action, func(t *testing.T) {
			eq := &fakeEnqueuer{}
			h := NewHandler(secret, eq)
			body := validPRPayload(action)

			req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(body))
			req.Header.Set("X-GitHub-Event", "pull_request")
			req.Header.Set("X-GitHub-Delivery", "deliv-1")
			req.Header.Set("X-Hub-Signature-256", sign(secret, body))

			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)

			if rr.Code != http.StatusAccepted {
				t.Fatalf("got status %d, want %d: %s", rr.Code, http.StatusAccepted, rr.Body.String())
			}
			if len(eq.jobs) != 1 {
				t.Fatalf("got %d jobs, want 1", len(eq.jobs))
			}
			j := eq.jobs[0]
			if j.InstallationID != 999 || j.Owner != "devangc006" || j.Repo != "ci-access-diff" || j.PRNumber != 42 || j.BaseSHA != "1111111" || j.HeadSHA != "2222222" {
				t.Fatalf("unexpected job: %+v", j)
			}
		})
	}
}

func TestHandlerRejectsInvalidSignature(t *testing.T) {
	eq := &fakeEnqueuer{}
	h := NewHandler([]byte("right-secret"), eq)
	body := validPRPayload("opened")

	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(body))
	req.Header.Set("X-GitHub-Event", "pull_request")
	req.Header.Set("X-Hub-Signature-256", sign([]byte("wrong-secret"), body))

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("got status %d, want %d", rr.Code, http.StatusUnauthorized)
	}
	if len(eq.jobs) != 0 {
		t.Fatal("job should not be enqueued on invalid signature")
	}
}

func TestHandlerIgnoresOtherEventsAndActions(t *testing.T) {
	secret := []byte("secret")
	eq := &fakeEnqueuer{}
	h := NewHandler(secret, eq)

	cases := []struct {
		event  string
		action string
	}{
		{"push", "opened"},
		{"pull_request", "closed"},
		{"pull_request", "labeled"},
	}

	for _, tc := range cases {
		body := validPRPayload(tc.action)
		req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(body))
		req.Header.Set("X-GitHub-Event", tc.event)
		req.Header.Set("X-Hub-Signature-256", sign(secret, body))

		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s/%s: got status %d, want %d", tc.event, tc.action, rr.Code, http.StatusOK)
		}
	}
	if len(eq.jobs) != 0 {
		t.Fatalf("expected 0 enqueued jobs, got %d", len(eq.jobs))
	}
}

func TestHandlerReturns503WhenQueueFull(t *testing.T) {
	secret := []byte("secret")
	h := NewHandler(secret, &fakeEnqueuer{full: true})
	body := validPRPayload("opened")

	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(body))
	req.Header.Set("X-GitHub-Event", "pull_request")
	req.Header.Set("X-Hub-Signature-256", sign(secret, body))

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("got status %d, want %d", rr.Code, http.StatusServiceUnavailable)
	}
}

func TestHandlerRejectsNonPost(t *testing.T) {
	h := NewHandler([]byte("secret"), &fakeEnqueuer{})
	req := httptest.NewRequest(http.MethodGet, "/webhook", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("got status %d, want %d", rr.Code, http.StatusMethodNotAllowed)
	}
}

func TestQueueProcessesJobsAndShutsDownCleanly(t *testing.T) {
	var processed atomic.Int32
	done := make(chan struct{})

	q := NewQueue(4, func(ctx context.Context, job Job) error {
		if job.PRNumber == 2 {
			return errors.New("boom")
		}
		if processed.Add(1) == 1 {
			close(done)
		}
		return nil
	}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	q.Start(ctx, 2)

	if !q.Enqueue(Job{PRNumber: 1}) {
		t.Fatal("failed to enqueue job 1")
	}
	if !q.Enqueue(Job{PRNumber: 2}) {
		t.Fatal("failed to enqueue job 2")
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for job processing")
	}

	cancel()
	q.Wait()
}

func TestHandlerInstallationDeletedCallsUninstall(t *testing.T) {
	secret := []byte("secret")
	var deletedID int64
	h := NewHandler(secret, &fakeEnqueuer{})
	h.SetUninstallHandler(func(id int64) error {
		deletedID = id
		return nil
	})
	body := []byte(`{"action":"deleted","installation":{"id":555}}`)
	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(body))
	req.Header.Set("X-GitHub-Event", "installation")
	req.Header.Set("X-Hub-Signature-256", sign(secret, body))

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || deletedID != 555 {
		t.Fatalf("status=%d deletedID=%d", rr.Code, deletedID)
	}
}

func TestQueueRecoversFromWorkerPanic(t *testing.T) {
	done := make(chan struct{})
	q := NewQueue(2, func(ctx context.Context, job Job) error {
		if job.PRNumber == 1 {
			panic("unexpected crash")
		}
		close(done)
		return nil
	}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q.Start(ctx, 1)

	q.Enqueue(Job{PRNumber: 1})
	q.Enqueue(Job{PRNumber: 2})

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not recover from panic to process next job")
	}
	cancel()
	q.Wait()
}
