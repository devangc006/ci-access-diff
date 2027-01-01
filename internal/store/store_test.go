package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestStoreDedupCoalesceAndDeleteInstallation(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	dup, coal, err := s.EnqueueJob(ctx, JobRecord{
		DeliveryID: "d1", InstallationID: 10, Owner: "org", Repo: "app", PRNumber: 1,
		BaseSHA: "a", HeadSHA: "b", Action: "opened",
	})
	if err != nil || dup || coal != 0 {
		t.Fatalf("first enqueue: dup=%v coal=%d err=%v", dup, coal, err)
	}

	// Duplicate delivery ID must be dropped.
	dup, _, err = s.EnqueueJob(ctx, JobRecord{
		DeliveryID: "d1", InstallationID: 10, Owner: "org", Repo: "app", PRNumber: 1,
		BaseSHA: "a", HeadSHA: "b", Action: "opened",
	})
	if err != nil || !dup {
		t.Fatalf("expected duplicate delivery to be dropped: dup=%v err=%v", dup, err)
	}

	// Newer push on same PR coalesces d1.
	dup, coal, err = s.EnqueueJob(ctx, JobRecord{
		DeliveryID: "d2", InstallationID: 10, Owner: "org", Repo: "app", PRNumber: 1,
		BaseSHA: "a", HeadSHA: "c", Action: "synchronize",
	})
	if err != nil || dup || coal != 1 {
		t.Fatalf("expected 1 coalesced job: dup=%v coal=%d err=%v", dup, coal, err)
	}

	// Blob isolation across installations.
	if err := s.PutBlob(ctx, 10, "sha-1", []byte("private-10")); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.GetBlob(ctx, 20, "sha-1"); err != nil || ok {
		t.Fatalf("blob leaked across installations: ok=%v err=%v", ok, err)
	}
	data, ok, err := s.GetBlob(ctx, 10, "sha-1")
	if err != nil || !ok || string(data) != "private-10" {
		t.Fatalf("unexpected blob read: %q ok=%v err=%v", string(data), ok, err)
	}

	// Uninstall purges all installation data.
	if err := s.DeleteInstallation(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.GetBlob(ctx, 10, "sha-1"); err != nil || ok {
		t.Fatalf("expected installation 10 blobs deleted: ok=%v err=%v", ok, err)
	}
	depth, err := s.QueueDepth(ctx)
	if err != nil || depth != 0 {
		t.Fatalf("expected 0 pending jobs after uninstall, got %d (err=%v)", depth, err)
	}

	// Expiry removes old blobs.
	if err := s.PutBlob(ctx, 20, "sha-2", []byte("old")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExpireBlobs(ctx, -1*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.GetBlob(ctx, 20, "sha-2"); err != nil || ok {
		t.Fatalf("expected expired blob removed: ok=%v err=%v", ok, err)
	}
}
