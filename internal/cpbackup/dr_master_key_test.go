package cpbackup

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/glincker/levelrail/internal/secrets"
)

func seedDEK(t *testing.T, e *drEnv, mk *secrets.MasterKey) {
	t.Helper()
	_, wrapped, err := mk.GenerateDEK()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.db.SaveServiceDEK(context.Background(), "web", wrapped); err != nil {
		t.Fatal(err)
	}
}

func keyCheckFor(mk *secrets.MasterKey) *KeyCheck {
	return &KeyCheck{Source: "test", Fingerprint: mk.Fingerprint(), Unwraps: func(w [][]byte) int { return mk.ProbeWrappedDEKs(w).Unwrapped }}
}

func TestRestoreMasterKeyCheck(t *testing.T) {
	e := newDREnv(t)
	e.configure(nil)
	mk, _ := secrets.GenerateMasterKey()
	other, _ := secrets.GenerateMasterKey()
	seedDEK(t, e, mk)
	e.svc.MasterFingerprint = mk.Fingerprint
	m := e.backup()
	if m.MasterKeyFP != mk.Fingerprint() {
		t.Fatalf("manifest fingerprint = %q", m.MasterKeyFP)
	}
	live := filepath.Join(t.TempDir(), "levelrail.db")

	rep, err := restoreFrom(t, e, m.Key, live, func(o *RestoreOptions) { o.DryRun = true; o.MasterKey = keyCheckFor(other) })
	if !errors.Is(err, ErrMasterKeyMismatch) {
		t.Fatalf("mismatched key dry run err = %v", err)
	}
	last := rep.Checks[len(rep.Checks)-1]
	if last.Name != "master_key" || last.OK || !strings.Contains(last.Detail, "escrow bundle") {
		t.Fatalf("check = %+v", last)
	}
	if _, err := restoreFrom(t, e, m.Key, live, func(o *RestoreOptions) { o.DryRun = true; o.MasterKey = keyCheckFor(mk) }); err != nil {
		t.Fatalf("matching key dry run: %v", err)
	}
}

func TestRestoreMasterKeyCheckOldManifestWarns(t *testing.T) {
	e := newDREnv(t)
	e.configure(nil)
	mk, _ := secrets.GenerateMasterKey()
	seedDEK(t, e, mk)
	m := e.backup()
	if m.MasterKeyFP != "" {
		t.Fatal("manifest should omit the fingerprint when none is known")
	}
	live := filepath.Join(t.TempDir(), "levelrail.db")
	rep, err := restoreFrom(t, e, m.Key, live, func(o *RestoreOptions) { o.DryRun = true; o.MasterKey = keyCheckFor(mk) })
	if err != nil {
		t.Fatalf("old manifest restore: %v", err)
	}
	found := false
	for _, c := range rep.Checks {
		if c.Name == "master_key" && c.OK && strings.Contains(c.Detail, "warning") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no warning check: %+v", rep.Checks)
	}
}

func TestEscrowBackupKeyAndStaleness(t *testing.T) {
	e := newDREnv(t)
	e.configure(nil)
	ctx := context.Background()
	mk, _ := secrets.GenerateMasterKey()
	active := mk.Fingerprint()
	e.svc.MasterFingerprint = func() string { return active }
	files := map[string]string{BackupKeyFile: "AGE-SECRET-KEY-backup"}
	b, err := e.svc.BuildEscrow(ctx, EscrowInput{EscrowMaterial: EscrowMaterial{MasterKey: mk.String(), Files: files}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := OpenEscrow([]byte(b.Armored), []age.Identity{e.id})
	if err != nil || p.MissingBackupKey() || p.Files[BackupKeyFile] != "AGE-SECRET-KEY-backup" {
		t.Fatalf("payload = %+v, err = %v", p.Files, err)
	}
	old, err := e.svc.BuildEscrow(ctx, EscrowInput{EscrowMaterial: EscrowMaterial{MasterKey: mk.String()}})
	if err != nil {
		t.Fatal(err)
	}
	if p, err := OpenEscrow([]byte(old.Armored), []age.Identity{e.id}); err != nil || !p.MissingBackupKey() {
		t.Fatalf("bundle without the backup key: err = %v", err)
	}
	if staleWarning(t, e) {
		t.Fatal("fresh escrow flagged stale")
	}
	if err := e.svc.AckEscrow(ctx); err != nil {
		t.Fatal(err)
	}
	// A rotation commits through RotateServiceDEKs, which also clears the acknowledgement.
	next, _ := secrets.GenerateMasterKey()
	seedDEK(t, e, mk)
	if _, err := secrets.NewManager(e.db, mk).RotateMasterKey(ctx, next.String()); err != nil {
		t.Fatal(err)
	}
	active = next.Fingerprint()
	if !staleWarning(t, e) || !e.settings().EscrowAckedAt.IsZero() {
		t.Fatal("rotation did not flag the escrow as stale and clear the acknowledgement")
	}
	if _, err := e.svc.BuildEscrow(ctx, EscrowInput{EscrowMaterial: EscrowMaterial{MasterKey: next.String()}}); err != nil {
		t.Fatal(err)
	}
	if staleWarning(t, e) {
		t.Fatal("regenerated escrow still stale")
	}
}

func staleWarning(t *testing.T, e *drEnv) bool {
	t.Helper()
	st, err := e.svc.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range st.Warnings {
		if w.Code == "escrow_stale" {
			return true
		}
	}
	return false
}
