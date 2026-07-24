package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestRecordWritesJSONLine verifies that Record emits exactly one JSON line
// whose fields carry the call args, and that Close flushes/closes the file.
// The Record signature here MUST match api.Logger.Record so that main.go can
// wire *FileLogger as the api Handler's audit logger.
func TestRecordWritesJSONLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := NewFileLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Record("add", "alice", "homepage", "123", "SHA256:abc", "ok")
	l.Close()

	f, _ := os.Open(path)
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		t.Fatal("no line")
	}
	var entry map[string]string
	json.Unmarshal(sc.Bytes(), &entry)
	if entry["op"] != "add" || entry["ssh_username"] != "alice" || entry["fingerprint"] != "SHA256:abc" {
		t.Errorf("entry=%v", entry)
	}
	if entry["client_cn"] != "homepage" || entry["client_serial"] != "123" || entry["result"] != "ok" {
		t.Errorf("entry=%v", entry)
	}
	if entry["ts"] == "" {
		t.Error("missing ts")
	}
	// exactly one line
	if sc.Scan() {
		t.Errorf("extra line: %q", sc.Text())
	}
}

// TestRecordIsConcurrentSafe hammers Record from many goroutines to confirm
// the mutex serializes writes (no interleaved/corrupt JSON lines).
func TestRecordIsConcurrentSafe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := NewFileLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	for i := 0; i < 50; i++ {
		go func() {
			l.Record("add", "alice", "homepage", "1", "SHA256:x", "ok")
			done <- struct{}{}
		}()
	}
	for i := 0; i < 50; i++ {
		<-done
	}
	l.Close()

	f, _ := os.Open(path)
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		var e map[string]string
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("line %d not valid JSON: %v (line=%q)", n, err, sc.Text())
		}
		n++
	}
	if n != 50 {
		t.Errorf("got %d lines, want 50", n)
	}
}
