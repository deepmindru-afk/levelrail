package secrets

import (
	"errors"
	"fmt"

	"github.com/glincker/levelrail/internal/store"
)

// ErrMasterKeyMismatch means none of the stored DEKs unwrap under the active master key.
var ErrMasterKeyMismatch = errors.New("the master key does not match the stored secrets")

// KeyProbe is the outcome of trying the master key against stored DEKs.
type KeyProbe struct {
	Sampled   int
	Unwrapped int
}

// Mismatch is true when DEKs exist and not one of them unwraps.
func (p KeyProbe) Mismatch() bool { return p.Sampled > 0 && p.Unwrapped == 0 }

// ProbeWrappedDEKs counts how many of wrapped unwrap under mk.
func (mk *MasterKey) ProbeWrappedDEKs(wrapped [][]byte) KeyProbe {
	p := KeyProbe{Sampled: len(wrapped)}
	for _, w := range wrapped {
		if _, err := mk.UnwrapDEK(WrappedDEK(w)); err == nil {
			p.Unwrapped++
		}
	}
	return p
}

// ProbeServiceDEKs tries mk against every row and names the apps whose DEK does not unwrap.
func (mk *MasterKey) ProbeServiceDEKs(rows []store.WrappedServiceDEK) (p KeyProbe, failed []string) {
	p.Sampled = len(rows)
	for _, r := range rows {
		if _, err := mk.UnwrapDEK(WrappedDEK(r.Wrapped)); err == nil {
			p.Unwrapped++
		} else {
			failed = append(failed, r.ServiceName)
		}
	}
	return p, failed
}

// ProbeServiceDEKs tries the active master key against every row.
func (m *Manager) ProbeServiceDEKs(rows []store.WrappedServiceDEK) (KeyProbe, []string) {
	return m.masterKey().ProbeServiceDEKs(rows)
}

// ProbeWrappedDEKs tries the active master key against wrapped.
func (m *Manager) ProbeWrappedDEKs(wrapped [][]byte) KeyProbe {
	return m.masterKey().ProbeWrappedDEKs(wrapped)
}

// MasterFingerprint returns the active master key's fingerprint.
func (m *Manager) MasterFingerprint() string { return m.masterKey().Fingerprint() }

// MismatchError explains a key mismatch and how to recover; source names where the key came from.
func MismatchError(source string, p KeyProbe) error {
	return fmt.Errorf("%w: none of the %d stored secret keys unwrap under the master key loaded from %s. "+
		"Recovery: restore the correct master.key (or APP_MASTER_KEY) from your copy or the escrow bundle "+
		"(levelrail-cli control-plane-backups escrow open <bundle> --identity <file> --extract DIR), then start again. "+
		"If the key is truly lost, run \"levelrail accept-lost-master-key --confirm %s\" to start with every stored secret marked unreadable",
		ErrMasterKeyMismatch, p.Sampled, source, LostKeyConfirmWord)
}

// LostKeyConfirmWord must be typed to accept a lost master key.
const LostKeyConfirmWord = "secrets-are-lost"
