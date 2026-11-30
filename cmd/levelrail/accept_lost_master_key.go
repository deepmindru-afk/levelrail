package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/glincker/levelrail/internal/secrets"
	"github.com/glincker/levelrail/internal/store"
)

// runAcceptLostMasterKey is the break-glass for a master key that is gone for good:
// it keeps (or creates) the key in place, records it as accepted and gives every app whose
// data key no longer unwraps a fresh one, so its secrets can be set again.
func runAcceptLostMasterKey(ctx context.Context, args []string, dataDir string, stdout io.Writer, openStore func(context.Context) (*store.DB, error)) error {
	fs := flag.NewFlagSet("accept-lost-master-key", flag.ContinueOnError)
	fs.SetOutput(stdout)
	confirm := fs.String("confirm", "", "type "+secrets.LostKeyConfirmWord+" to confirm")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *confirm != secrets.LostKeyConfirmWord {
		return fmt.Errorf("this accepts that every secret stored under the lost master key is unreadable and must be set again; restore master.key or the escrow bundle instead if you can. To go ahead rerun with --confirm %s", secrets.LostKeyConfirmWord)
	}
	db, err := openStore(ctx)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() { _ = db.Close() }()

	var mk *secrets.MasterKey
	source := "APP_MASTER_KEY"
	if serialized := os.Getenv("APP_MASTER_KEY"); serialized != "" {
		mk, err = loadEnvMasterKey(ctx, serialized)
	} else {
		mk, source, err = loadOrCreateMasterKey(dataDir, nil)
	}
	if err != nil {
		return err
	}
	rows, err := db.WrappedDEKs(ctx)
	if err != nil {
		return err
	}
	_, failed := mk.ProbeServiceDEKs(rows)
	if len(failed) == 0 {
		return errors.New("the master key in place already unwraps every stored secret key, so there is nothing to accept: start the control plane normally")
	}
	unreadable := len(failed)
	if err := db.AcceptLostMasterKey(ctx, mk.Fingerprint(), unreadable, time.Now()); err != nil {
		return err
	}
	// A fresh data key per affected app lets its secrets be set again; the old values stay unreadable either way.
	for _, svc := range failed {
		_, wrapped, err := mk.GenerateDEK()
		if err != nil {
			return fmt.Errorf("generate a new data key for %s: %w", svc, err)
		}
		if err := db.ReplaceServiceDEK(ctx, svc, wrapped); err != nil {
			return err
		}
	}
	_, _ = fmt.Fprintf(stdout, "WARNING: accepted the master key at %s as a replacement for a lost key.\n", source)
	_, _ = fmt.Fprintf(stdout, "WARNING: %d stored app secret keys could not be read and were replaced. Set the secrets of these apps again after the control plane starts: %s\n", unreadable, strings.Join(failed, ", "))
	_, _ = fmt.Fprintln(stdout, "WARNING: back up the new master key now and generate a new escrow bundle.")
	return nil
}
