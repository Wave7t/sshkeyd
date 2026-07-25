package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"sshkeyd/internal/sshkey"
)

// stubAudit captures the last Record() call so tests can assert audit logging.
type stubAudit struct {
	lastOp, lastUser, lastCN, lastSerial, lastFP, lastResult string
	called                                                   bool
}

func (s *stubAudit) Record(op, sshUsername, clientCN, clientSerial, fingerprint, result string) {
	s.lastOp, s.lastUser, s.lastCN, s.lastSerial, s.lastFP, s.lastResult = op, sshUsername, clientCN, clientSerial, fingerprint, result
	s.called = true
}

// newHandlerForTest wires a Handler over a fresh temp-backed Store with a
// validated "alice" user. Returns the handler and the validated user.
func newHandlerForTest(t *testing.T) (*Handler, *sshkey.User) {
	t.Helper()
	store, user, root := sshkey.NewTestStore()
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	return NewHandler(store, &stubAudit{}), user
}

// A valid ed25519 public key + its SHA256 fingerprint, reused from the
// sshkey parse_test.go fixtures (kept self-contained here to avoid exporting
// test constants across packages).
const (
	testEd25519Line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEp9EKh/lQPQ0Z4l078xPXibMagjkseCAGkiANU5ILMw alice@laptop"
	testEd25519FP   = "SHA256:P6SnK6crDlDwlxZK1Agoyp0YprIa7uhgjnx3zu0qYXM"
)

// splitKey returns (type, base64) parsed from a one-line OpenSSH pubkey.
func splitKey(t *testing.T, line string) (ktype, b64 string) {
	t.Helper()
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 {
		t.Fatalf("bad test key line: %q", line)
	}
	return parts[0], parts[1]
}

// ---- add ----

func TestAddRejectsBadUsername(t *testing.T) {
	h, _ := newHandlerForTest(t)
	body, _ := json.Marshal(addRequest{SSHUsername: "../etc", KeyType: "ssh-ed25519", PubkeyB64: "AA", Fingerprint: "x"})
	req := httptest.NewRequest(http.MethodPost, "/v1/keys/add", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var resp keyResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.OK || resp.ErrorCode != "INVALID_USERNAME" {
		t.Errorf("resp=%+v want ok=false code=INVALID_USERNAME", resp)
	}
}

func TestAddRejectsUnknownUsername(t *testing.T) {
	h, _ := newHandlerForTest(t)
	// "bob" is well-shaped but the fake resolver will still resolve it (it
	// creates the dir on Lookup), so this mainly guards the shape path; use a
	// name the resolver accepts but ValidateUser rejects via uid floor — covered
	// elsewhere. Here we assert a malformed name is rejected.
	body, _ := json.Marshal(addRequest{SSHUsername: "a b", KeyType: "ssh-ed25519", PubkeyB64: "AA", Fingerprint: "x"})
	req := httptest.NewRequest(http.MethodPost, "/v1/keys/add", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var resp keyResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.ErrorCode != "INVALID_USERNAME" {
		t.Errorf("resp=%+v want INVALID_USERNAME", resp)
	}
}

func TestAddRejectsBadPubkey(t *testing.T) {
	h, _ := newHandlerForTest(t)
	body, _ := json.Marshal(addRequest{SSHUsername: "alice", KeyType: "ssh-ed25519", PubkeyB64: "not-base64!!", Fingerprint: "x"})
	req := httptest.NewRequest(http.MethodPost, "/v1/keys/add", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var resp keyResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.OK || resp.ErrorCode != "INVALID_PUBKEY" {
		t.Errorf("resp=%+v want ok=false code=INVALID_PUBKEY", resp)
	}
}

func TestAddRejectsFingerprintMismatch(t *testing.T) {
	h, _ := newHandlerForTest(t)
	ktype, b64 := splitKey(t, testEd25519Line)
	body, _ := json.Marshal(addRequest{SSHUsername: "alice", KeyType: ktype, PubkeyB64: b64, Fingerprint: "SHA256:wrong"})
	req := httptest.NewRequest(http.MethodPost, "/v1/keys/add", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var resp keyResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.OK || resp.ErrorCode != "INVALID_PUBKEY" {
		t.Errorf("resp=%+v want ok=false code=INVALID_PUBKEY (fingerprint mismatch)", resp)
	}
}

func TestAddSucceedsAndAudits(t *testing.T) {
	h, _ := newHandlerForTest(t)
	audit := h.Audit.(*stubAudit)
	ktype, b64 := splitKey(t, testEd25519Line)
	body, _ := json.Marshal(addRequest{SSHUsername: "alice", KeyType: ktype, PubkeyB64: b64, Fingerprint: testEd25519FP, Label: "laptop"})
	req := httptest.NewRequest(http.MethodPost, "/v1/keys/add", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var resp keyResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if !resp.OK || resp.Fingerprint != testEd25519FP {
		t.Errorf("resp=%+v want ok=true fp=%s", resp, testEd25519FP)
	}
	if !audit.called || audit.lastOp != "add" || audit.lastUser != "alice" || audit.lastFP != testEd25519FP || audit.lastResult != "ok" {
		t.Errorf("audit not recorded correctly: %+v", audit)
	}
}

func TestAddDuplicateIsIdempotent(t *testing.T) {
	h, _ := newHandlerForTest(t)
	ktype, b64 := splitKey(t, testEd25519Line)
	body, _ := json.Marshal(addRequest{SSHUsername: "alice", KeyType: ktype, PubkeyB64: b64, Fingerprint: testEd25519FP})
	req := httptest.NewRequest(http.MethodPost, "/v1/keys/add", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req) // first add
	var resp1 keyResponse
	json.NewDecoder(rec.Body).Decode(&resp1)
	if !resp1.OK {
		t.Fatalf("first add failed: %+v", resp1)
	}
	// second add — idempotent: OK true, code KEY_EXISTS
	req2 := httptest.NewRequest(http.MethodPost, "/v1/keys/add", bytes.NewReader(body))
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	var resp2 keyResponse
	json.NewDecoder(rec2.Body).Decode(&resp2)
	if !resp2.OK || resp2.ErrorCode != "KEY_EXISTS" || resp2.Fingerprint != testEd25519FP {
		t.Errorf("duplicate add resp=%+v want ok=true code=KEY_EXISTS", resp2)
	}
}

// ---- remove ----

func TestRemoveRejectsBadUsername(t *testing.T) {
	h, _ := newHandlerForTest(t)
	body, _ := json.Marshal(removeRequest{SSHUsername: "root", Fingerprint: testEd25519FP})
	req := httptest.NewRequest(http.MethodPost, "/v1/keys/remove", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var resp keyResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.OK || resp.ErrorCode != "INVALID_USERNAME" {
		t.Errorf("resp=%+v want INVALID_USERNAME", resp)
	}
}

func TestRemoveMissingIsIdempotent(t *testing.T) {
	h, _ := newHandlerForTest(t)
	body, _ := json.Marshal(removeRequest{SSHUsername: "alice", Fingerprint: "SHA256:unknown"})
	req := httptest.NewRequest(http.MethodPost, "/v1/keys/remove", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var resp keyResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if !resp.OK || resp.ErrorCode != "KEY_NOT_FOUND" {
		t.Errorf("resp=%+v want ok=true code=KEY_NOT_FOUND (idempotent)", resp)
	}
}

func TestRemoveAfterAddSucceeds(t *testing.T) {
	h, _ := newHandlerForTest(t)
	ktype, b64 := splitKey(t, testEd25519Line)
	// add
	addBody, _ := json.Marshal(addRequest{SSHUsername: "alice", KeyType: ktype, PubkeyB64: b64, Fingerprint: testEd25519FP})
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/keys/add", bytes.NewReader(addBody)))
	// remove
	remBody, _ := json.Marshal(removeRequest{SSHUsername: "alice", Fingerprint: testEd25519FP})
	req := httptest.NewRequest(http.MethodPost, "/v1/keys/remove", bytes.NewReader(remBody))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var resp keyResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if !resp.OK || resp.Fingerprint != testEd25519FP {
		t.Errorf("resp=%+v want ok=true fp=%s", resp, testEd25519FP)
	}
	audit := h.Audit.(*stubAudit)
	if audit.lastOp != "remove" {
		t.Errorf("audit lastOp=%q want remove", audit.lastOp)
	}
}

// ---- list ----

func TestListRejectsBadUsername(t *testing.T) {
	h, _ := newHandlerForTest(t)
	body, _ := json.Marshal(listRequest{SSHUsername: "UPPER"})
	req := httptest.NewRequest(http.MethodPost, "/v1/keys/list", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var resp keyResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.OK || resp.ErrorCode != "INVALID_USERNAME" {
		t.Errorf("resp=%+v want INVALID_USERNAME", resp)
	}
}

func TestListReturnsFingerprints(t *testing.T) {
	h, _ := newHandlerForTest(t)
	ktype, b64 := splitKey(t, testEd25519Line)
	// add one key
	addBody, _ := json.Marshal(addRequest{SSHUsername: "alice", KeyType: ktype, PubkeyB64: b64, Fingerprint: testEd25519FP})
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/keys/add", bytes.NewReader(addBody)))
	// list
	listBody, _ := json.Marshal(listRequest{SSHUsername: "alice"})
	req := httptest.NewRequest(http.MethodPost, "/v1/keys/list", bytes.NewReader(listBody))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var resp struct {
		OK        bool `json:"ok"`
		Keys      []struct {
			Type        string `json:"type"`
			Comment     string `json:"comment"`
			Fingerprint string `json:"fingerprint"`
		} `json:"keys"`
		ErrorCode    string `json:"error_code"`
		ErrorMessage string `json:"error_message"`
	}
	json.NewDecoder(rec.Body).Decode(&resp)
	if !resp.OK {
		t.Errorf("resp=%+v want ok=true", resp)
	}
	if len(resp.Keys) != 1 || resp.Keys[0].Fingerprint != testEd25519FP {
		t.Errorf("keys=%+v want fingerprint %s", resp.Keys, testEd25519FP)
	}
}

// ---- routing ----

func TestUnknownPathReturns404(t *testing.T) {
	h, _ := newHandlerForTest(t)
	req := httptest.NewRequest(http.MethodPost, "/v1/keys/bogus", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("status=%d want 404", rec.Code)
	}
	var resp keyResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.OK || resp.ErrorCode != "NOT_FOUND" {
		t.Errorf("resp=%+v want NOT_FOUND", resp)
	}
}

func TestBadJSONAddReturnsInvalidPubkey(t *testing.T) {
	h, _ := newHandlerForTest(t)
	req := httptest.NewRequest(http.MethodPost, "/v1/keys/add", strings.NewReader("{not json"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var resp keyResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.OK || resp.ErrorCode != "INVALID_PUBKEY" {
		t.Errorf("resp=%+v want INVALID_PUBKEY on bad json", resp)
	}
}

// TestBadJSONCodeIsUnifiedAcrossHandlers locks in the review fix: all three
// endpoints must return the SAME error code for malformed JSON. Previously
// list used INVALID_USERNAME while add/remove used INVALID_PUBKEY.
func TestBadJSONCodeIsUnifiedAcrossHandlers(t *testing.T) {
	cases := []string{"/v1/keys/add", "/v1/keys/remove", "/v1/keys/list"}
	for _, path := range cases {
		h, _ := newHandlerForTest(t)
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{not json"))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var resp keyResponse
		json.NewDecoder(rec.Body).Decode(&resp)
		if resp.OK || resp.ErrorCode != "INVALID_PUBKEY" {
			t.Errorf("%s: resp=%+v want INVALID_PUBKEY on bad json", path, resp)
		}
	}
}
