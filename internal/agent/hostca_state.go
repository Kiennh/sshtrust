package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// hostCAStateFile is the record of what the CA last said about its Host CA.
const hostCAStateFile = "host_ca.json"

// HostCAState is the durable answer of the CA about its Host CA (R4-01).
//
// known_hosts holds the Host CA key, but the file can vanish (deleted by hand,
// a failed write, an older version) and then the client cannot tell "this CA
// has no Host CA" from "the Host CA file was lost". This record tells them
// apart: a missing known_hosts is refetched from the CA unless the record says
// the CA had none. HostPattern keeps the pattern in force for the case where
// the CA cannot be asked and discovery.json is gone. CAURL ties the record to
// one CA; another CA's record is ignored.
//
// UserCA is the user CA key (authorized_keys form) that signed the certificates
// of this CA. A certificate that is not signed by it is not reused, even when it
// still covers the principal (R5-02). Empty in records written by older versions.
type HostCAState struct {
	CAURL       string    `json:"ca_url"`
	HasHostCA   bool      `json:"has_host_ca"`
	HostPattern string    `json:"host_pattern,omitempty"`
	CheckedAt   time.Time `json:"checked_at"`
	UserCA      string    `json:"user_ca,omitempty"`
}

// LoadHostCAState returns the record in dir, or nil when there is none or it is
// unreadable. nil means unknown: the caller must then treat the CA as possibly
// holding a Host CA.
func LoadHostCAState(dir string) *HostCAState {
	b, err := os.ReadFile(filepath.Join(dir, hostCAStateFile))
	if err != nil || len(b) > 64<<10 {
		return nil
	}
	var st HostCAState
	if json.Unmarshal(b, &st) != nil || st.CAURL == "" {
		return nil
	}
	return &st
}

// SaveHostCAState writes the record atomically with mode 0600.
func SaveHostCAState(dir string, st *HostCAState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, hostCAStateFile), b, 0o600)
}
