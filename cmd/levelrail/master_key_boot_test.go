package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glincker/levelrail/internal/secrets"
	"github.com/glincker/levelrail/internal/store"
)

func bootTestDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "levelrail.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func seedWrappedDEK(t *testing.T, db *store.DB, mk *secrets.MasterKey, svc string) {
	t.Helper()
	_, wrapped, err := mk.GenerateDEK()
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveServiceDEK(context.Background(), svc, wrapped); err != nil {
		t.Fatal(err)
	}
}

func TestBootMasterKeyWrongKeyRefuses(t *testing.T) {
	t.Setenv("APP_MASTER_KEY", "")
	dataDir := t.TempDir()
	db := bootTestDB(t)
	orig, _ := secrets.GenerateMasterKey()
	seedWrappedDEK(t, db, orig, "web")
	wrong, _ := secrets.GenerateMasterKey()
	if err := os.WriteFile(filepath.Join(dataDir, masterKeyFilename), []byte(wrong.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := loadSecretsManager(db, dataDir)
	if !errors.Is(err, secrets.ErrMasterKeyMismatch) || !strings.Contains(err.Error(), "accept-lost-master-key") || !strings.Contains(err.Error(), "escrow") {
		t.Fatalf("err = %v", err)
	}
}

func TestBootMasterKeyMissingWithDEKsDoesNotGenerate(t *testing.T) {
	t.Setenv("APP_MASTER_KEY", "")
	dataDir := t.TempDir()
	db := bootTestDB(t)
	orig, _ := secrets.GenerateMasterKey()
	seedWrappedDEK(t, db, orig, "web")
	_, _, err := loadSecretsManager(db, dataDir)
	if !errors.Is(err, secrets.ErrMasterKeyMismatch) {
		t.Fatalf("err = %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dataDir, masterKeyFilename)); !os.IsNotExist(statErr) {
		t.Fatal("a new master key file was written although stored secrets exist")
	}
}

func TestBootMasterKeyHealthyUnchanged(t *testing.T) {
	t.Setenv("APP_MASTER_KEY", "")
	dataDir := t.TempDir()
	db := bootTestDB(t)
	if _, _, err := loadSecretsManager(db, dataDir); err != nil {
		t.Fatalf("fresh install: %v", err)
	}
	mk, _, err := loadOrGenerateMasterKey(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	seedWrappedDEK(t, db, mk, "web")
	if _, _, err := loadSecretsManager(db, dataDir); err != nil {
		t.Fatalf("restart with matching key: %v", err)
	}
}

func TestBootMasterKeyLostOverride(t *testing.T) {
	t.Setenv("APP_MASTER_KEY", "")
	dataDir := t.TempDir()
	db := bootTestDB(t)
	orig, _ := secrets.GenerateMasterKey()
	seedWrappedDEK(t, db, orig, "web")
	open := func(context.Context) (*store.DB, error) { return db, nil }
	var out bytes.Buffer
	if err := runAcceptLostMasterKey(context.Background(), nil, dataDir, &out, open); err == nil {
		t.Fatal("override ran without the confirmation word")
	}
	if _, err := os.Stat(filepath.Join(dataDir, masterKeyFilename)); !os.IsNotExist(err) {
		t.Fatal("override without confirmation wrote a key")
	}
	dbPath := filepath.Join(t.TempDir(), "override.db")
	open = func(ctx context.Context) (*store.DB, error) { return store.Open(ctx, dbPath) }
	db2, err := open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db2.Close() })
	seedWrappedDEK(t, db2, orig, "web")
	if err := runAcceptLostMasterKey(context.Background(), []string{"--confirm", secrets.LostKeyConfirmWord}, dataDir, &out, open); err != nil {
		t.Fatalf("override: %v", err)
	}
	if !strings.Contains(out.String(), "WARNING") {
		t.Fatalf("output = %q", out.String())
	}
	mgr, _, err := loadSecretsManager(db2, dataDir)
	if err != nil {
		t.Fatalf("boot after override: %v", err)
	}
	ctx := context.Background()
	if err := mgr.SetValue(ctx, "web", "TOKEN", "fresh"); err != nil {
		t.Fatalf("set the secret again: %v", err)
	}
	if got, err := mgr.Resolve(ctx, "web", "TOKEN"); err != nil || got != "fresh" {
		t.Fatalf("read back = %q, %v", got, err)
	}
}

func TestBootMasterKeyMixedDEKsDeterministic(t *testing.T) {
	t.Setenv("APP_MASTER_KEY", "")
	dataDir := t.TempDir()
	db := bootTestDB(t)
	lost, _ := secrets.GenerateMasterKey()
	mk, _, err := loadOrGenerateMasterKey(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		seedWrappedDEK(t, db, lost, "old-"+string(rune('a'+i)))
	}
	seedWrappedDEK(t, db, mk, "new-app")
	for i := 0; i < 20; i++ {
		if _, _, err := loadSecretsManager(db, dataDir); err != nil {
			t.Fatalf("run %d: mixed DEKs refused boot: %v", i, err)
		}
	}
	var out bytes.Buffer
	dbPath := filepath.Join(t.TempDir(), "mixed.db")
	opener := func(ctx context.Context) (*store.DB, error) { return store.Open(ctx, dbPath) }
	db2, err := opener(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db2.Close() })
	seedWrappedDEK(t, db2, lost, "old-a")
	seedWrappedDEK(t, db2, mk, "new-app")
	if err := runAcceptLostMasterKey(context.Background(), []string{"--confirm", secrets.LostKeyConfirmWord}, dataDir, &out, opener); err != nil {
		t.Fatalf("accept with some unreadable keys: %v", err)
	}
	if !strings.Contains(out.String(), "old-a") || strings.Contains(out.String(), "new-app") {
		t.Fatalf("output = %q", out.String())
	}
}

type flakyKeyStore struct {
	*store.DB
	failures int
	calls    int
}

func (f *flakyKeyStore) WrappedDEKs(ctx context.Context) ([]store.WrappedServiceDEK, error) {
	f.calls++
	if f.calls <= f.failures {
		return nil, errors.New("database is locked (SQLITE_BUSY)")
	}
	return f.DB.WrappedDEKs(ctx)
}

func TestBootMasterKeyReadErrorRetriesThenContinues(t *testing.T) {
	old := bootKeyCheckBackoff
	bootKeyCheckBackoff = []time.Duration{time.Millisecond, time.Millisecond}
	t.Cleanup(func() { bootKeyCheckBackoff = old })
	db := bootTestDB(t)
	orig, _ := secrets.GenerateMasterKey()
	wrong, _ := secrets.GenerateMasterKey()
	seedWrappedDEK(t, db, orig, "web")
	mgr := secrets.NewManager(db, wrong)

	retried := &flakyKeyStore{DB: db, failures: 2}
	if err := verifyMasterKeyAtBoot(context.Background(), retried, mgr, "test"); !errors.Is(err, secrets.ErrMasterKeyMismatch) || retried.calls != 3 {
		t.Fatalf("after retries err = %v, calls = %d", err, retried.calls)
	}
	down := &flakyKeyStore{DB: db, failures: 100}
	if err := verifyMasterKeyAtBoot(context.Background(), down, mgr, "test"); err != nil {
		t.Fatalf("persistent read error must not block boot: %v", err)
	}
}
