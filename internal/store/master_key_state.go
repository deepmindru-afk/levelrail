package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"time"
)

// WrappedServiceDEK is one stored wrapped data key and the app it belongs to.
type WrappedServiceDEK struct {
	ServiceName string
	Wrapped     []byte
}

// WrappedDEKs returns every stored wrapped DEK in a stable order, so a key
// check gives the same answer on every run.
func (db *DB) WrappedDEKs(ctx context.Context) ([]WrappedServiceDEK, error) {
	return wrappedDEKs(ctx, db.DB)
}

// WrappedDEKsFile reads the same rows from a database file opened read only, such as a restore snapshot.
func WrappedDEKsFile(ctx context.Context, path string) ([]WrappedServiceDEK, error) {
	// A URL keeps spaces, '?' and '#' in the path from being read as URI syntax.
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}
	conn, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, fmt.Errorf("store: open snapshot: %w", err)
	}
	defer func() { _ = conn.Close() }()
	return wrappedDEKs(ctx, conn)
}

func wrappedDEKs(ctx context.Context, q *sql.DB) ([]WrappedServiceDEK, error) {
	rows, err := q.QueryContext(ctx, `SELECT service_name, wrapped_dek FROM service_secrets ORDER BY service_name`)
	if err != nil {
		return nil, fmt.Errorf("store: list wrapped DEKs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []WrappedServiceDEK
	for rows.Next() {
		var w WrappedServiceDEK
		if err := rows.Scan(&w.ServiceName, &w.Wrapped); err != nil {
			return nil, fmt.Errorf("store: list wrapped DEKs: %w", err)
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// ReplaceServiceDEK overwrites an app's wrapped DEK. Only the lost master key
// override uses it, for keys that can no longer be unwrapped.
func (db *DB) ReplaceServiceDEK(ctx context.Context, serviceName string, wrapped []byte) error {
	if _, err := db.ExecContext(ctx, `UPDATE service_secrets SET wrapped_dek = ? WHERE service_name = ?`, wrapped, serviceName); err != nil {
		return fmt.Errorf("store: replace DEK for %q: %w", serviceName, err)
	}
	return nil
}

// AcceptLostMasterKey records that the operator accepted masterFP although
// unreadable stored DEKs do not unwrap under it.
func (db *DB) AcceptLostMasterKey(ctx context.Context, masterFP string, unreadable int, at time.Time) error {
	_, err := db.ExecContext(ctx, `INSERT INTO master_key_lost_ack (id, master_fp, unreadable, accepted_at) VALUES (1, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET master_fp = excluded.master_fp, unreadable = excluded.unreadable, accepted_at = excluded.accepted_at`,
		masterFP, unreadable, at.UTC().Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("store: accept lost master key: %w", err)
	}
	return nil
}

// LostMasterKeyAcceptance returns the accepted fingerprint, or ok=false when none was recorded.
func (db *DB) LostMasterKeyAcceptance(ctx context.Context) (masterFP string, unreadable int, ok bool, err error) {
	err = db.QueryRowContext(ctx, `SELECT master_fp, unreadable FROM master_key_lost_ack WHERE id = 1`).Scan(&masterFP, &unreadable)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, false, nil
	}
	if err != nil {
		return "", 0, false, fmt.Errorf("store: read lost master key acceptance: %w", err)
	}
	return masterFP, unreadable, true, nil
}
