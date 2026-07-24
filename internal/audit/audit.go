// Package audit writes one JSON line per sshkeyd operation to an append-only
// log file. The Record signature matches internal/api.Logger.Record so that
// *FileLogger can be wired directly as the api Handler's audit logger.
package audit

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// FileLogger appends one JSON-encoded entry per Record call. It is safe for
// concurrent use: each Record takes the mutex and writes a single line
// atomically (json.Encoder emits no intermediate partial writes per Encode).
type FileLogger struct {
	mu sync.Mutex
	f  *os.File
}

// NewFileLogger opens (creating if needed, mode 0600) an append-only audit log
// at path.
func NewFileLogger(path string) (*FileLogger, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &FileLogger{f: f}, nil
}

// entry is the JSON shape of one audit line.
type entry struct {
	Time        string `json:"ts"`
	Op          string `json:"op"`
	SSHUsername string `json:"ssh_username"`
	ClientCN    string `json:"client_cn"`
	ClientSN    string `json:"client_serial"`
	Fingerprint string `json:"fingerprint"`
	Result      string `json:"result"`
}

// Record appends one audit line. Signature mirrors api.Logger.Record exactly
// (op, sshUsername, clientCN, clientSerial, fingerprint, result string).
func (l *FileLogger) Record(op, sshUsername, clientCN, clientSerial, fingerprint, result string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := entry{
		Time:        time.Now().UTC().Format(time.RFC3339),
		Op:          op,
		SSHUsername: sshUsername,
		ClientCN:    clientCN,
		ClientSN:    clientSerial,
		Fingerprint: fingerprint,
		Result:      result,
	}
	// json.Encoder.Encode emits a trailing newline and writes the whole JSON
	// object in one call; with the mutex held this guarantees no interleaving.
	_ = json.NewEncoder(l.f).Encode(e)
}

// Close closes the underlying file. It is the caller's responsibility to
// ensure no further Record calls happen after Close.
func (l *FileLogger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}
