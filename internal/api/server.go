// Package api exposes the /v1/keys/{add,remove,list} HTTP endpoints.
//
// All endpoints return the contract response
//
//	{ok, error_code, error_message, fingerprint}
//
// with HTTP 200 for application-level outcomes (including idempotent
// KEY_EXISTS/KEY_NOT_FOUND which are normalized to ok:true) and HTTP 404 for
// unknown routes. Errors from the store layer are mapped to contract codes via
// Handler.mapStoreErr.
package api

import (
	"encoding/json"
	"net/http"

	"sshkeyd/internal/sshkey"
)

// keyResponse is the contract response (homepage spec §6).
type keyResponse struct {
	OK           bool   `json:"ok"`
	ErrorCode    string `json:"error_code,omitempty"`
	ErrorMessage string `json:"error_message,omitempty"`
	Fingerprint  string `json:"fingerprint,omitempty"`
}

// Logger is the audit interface (implemented in internal/audit, Task 6).
// Record is called once per handled request with the operation, resolved ssh
// username, verified client cert CN + serial, the affected fingerprint, and a
// short result string ("ok" on success, otherwise the contract error code).
type Logger interface {
	Record(op, sshUsername, clientCN, clientSerial, fingerprint, result string)
}

// Handler routes /v1/keys/{add,remove,list}. ClientInfo is overridable for
// tests; production wires clientInfoFromRequest which reads the verified mTLS
// client certificate (set by internal/mtls).
type Handler struct {
	Store      *sshkey.Store
	Audit      Logger
	ClientInfo func(r *http.Request) (cn, serial string)
}

// NewHandler builds a Handler with the default (mTLS-based) client-info extractor.
func NewHandler(store *sshkey.Store, audit Logger) *Handler {
	return &Handler{Store: store, Audit: audit, ClientInfo: clientInfoFromRequest}
}

// ServeHTTP routes the three known endpoints; anything else is 404.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v1/keys/add":
		h.handleAdd(w, r)
	case "/v1/keys/remove":
		h.handleRemove(w, r)
	case "/v1/keys/list":
		h.handleList(w, r)
	default:
		writeJSON(w, http.StatusNotFound, keyResponse{OK: false, ErrorCode: "NOT_FOUND"})
	}
}

// addRequest is the JSON body for POST /v1/keys/add.
type addRequest struct {
	SSHUsername string `json:"ssh_username"`
	KeyType     string `json:"key_type"`
	PubkeyB64   string `json:"pubkey_b64"`
	Fingerprint string `json:"fingerprint"`
	Label       string `json:"label"`
	RequestID   string `json:"request_id"`
}

func (h *Handler) handleAdd(w http.ResponseWriter, r *http.Request) {
	var req addRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusOK, errResp("INVALID_PUBKEY", "malformed request body"))
		return
	}
	user, err := h.Store.ValidateUser(req.SSHUsername)
	if err != nil {
		writeJSON(w, http.StatusOK, errResp("INVALID_USERNAME", err.Error()))
		return
	}
	pub := &sshkey.PublicKey{Type: req.KeyType, Base64: req.PubkeyB64, Comment: req.Label}
	// Re-validate by parsing the canonical line (defense-in-depth): catches
	// type/blob mismatch, weak algorithms, options prefix, oversize blobs.
	line := pub.Type + " " + pub.Base64
	if req.Label != "" {
		line += " " + req.Label
	}
	if _, err := sshkey.ParsePublicKey(line); err != nil {
		writeJSON(w, http.StatusOK, errResp("INVALID_PUBKEY", "invalid public key"))
		return
	}
	// Fingerprint supplied by the caller must match the key they sent.
	parsed, _ := sshkey.ParsePublicKey(pub.Type + " " + pub.Base64)
	if parsed == nil || parsed.Fingerprint != req.Fingerprint {
		writeJSON(w, http.StatusOK, errResp("INVALID_PUBKEY", "fingerprint mismatch"))
		return
	}
	pub.Fingerprint = parsed.Fingerprint
	if err := h.Store.WriteKey(user, pub, req.Label); err != nil {
		writeJSON(w, http.StatusOK, h.mapStoreErr(err, req.Fingerprint))
		return
	}
	cn, serial := h.ClientInfo(r)
	h.Audit.Record("add", req.SSHUsername, cn, serial, pub.Fingerprint, "ok")
	writeJSON(w, http.StatusOK, keyResponse{OK: true, Fingerprint: pub.Fingerprint})
}

// removeRequest is the JSON body for POST /v1/keys/remove.
type removeRequest struct {
	SSHUsername string `json:"ssh_username"`
	Fingerprint string `json:"fingerprint"`
}

func (h *Handler) handleRemove(w http.ResponseWriter, r *http.Request) {
	var req removeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusOK, errResp("INVALID_PUBKEY", "malformed request body"))
		return
	}
	user, err := h.Store.ValidateUser(req.SSHUsername)
	if err != nil {
		writeJSON(w, http.StatusOK, errResp("INVALID_USERNAME", err.Error()))
		return
	}
	if err := h.Store.RemoveKey(user, req.Fingerprint); err != nil {
		writeJSON(w, http.StatusOK, h.mapStoreErr(err, req.Fingerprint))
		return
	}
	cn, serial := h.ClientInfo(r)
	h.Audit.Record("remove", req.SSHUsername, cn, serial, req.Fingerprint, "ok")
	writeJSON(w, http.StatusOK, keyResponse{OK: true, Fingerprint: req.Fingerprint})
}

// listRequest is the JSON body for POST /v1/keys/list.
type listRequest struct {
	SSHUsername string `json:"ssh_username"`
}

// keyInfo is one installed public key's client-facing view (no base64 blob).
type keyInfo struct {
	Type        string `json:"type"`
	Comment     string `json:"comment"`
	Fingerprint string `json:"fingerprint"`
}

// listResponse returns the installed keys on success (authorized_keys = source of truth).
type listResponse struct {
	OK           bool      `json:"ok"`
	Keys         []keyInfo `json:"keys,omitempty"`
	ErrorCode    string    `json:"error_code,omitempty"`
	ErrorMessage string    `json:"error_message,omitempty"`
}

func (h *Handler) handleList(w http.ResponseWriter, r *http.Request) {
	var req listRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		// Bad-JSON code is unified across all three handlers as INVALID_PUBKEY
		// (the contract's generic "client sent garbage" code); see handleAdd
		// and handleRemove for the same mapping.
		writeJSON(w, http.StatusOK, errResp("INVALID_PUBKEY", "malformed request body"))
		return
	}
	user, err := h.Store.ValidateUser(req.SSHUsername)
	if err != nil {
		writeJSON(w, http.StatusOK, errResp("INVALID_USERNAME", err.Error()))
		return
	}
	keys, err := h.Store.ListKeys(user)
	if err != nil {
		writeJSON(w, http.StatusOK, errResp("INTERNAL", "internal error"))
		return
	}
	infos := make([]keyInfo, 0, len(keys))
	for _, k := range keys {
		infos = append(infos, keyInfo{Type: k.Type, Comment: k.Comment, Fingerprint: k.Fingerprint})
	}
	writeJSON(w, http.StatusOK, listResponse{OK: true, Keys: infos})
}

// mapStoreErr converts sshkey sentinel errors to contract codes. Idempotent
// conditions (KEY_EXISTS / KEY_NOT_FOUND) are returned as OK:true so a client
// retrying an already-applied operation sees success.
func (h *Handler) mapStoreErr(err error, fp string) keyResponse {
	switch err {
	case sshkey.ErrKeyExists:
		return keyResponse{OK: true, ErrorCode: "KEY_EXISTS", Fingerprint: fp}
	case sshkey.ErrKeyNotFound:
		return keyResponse{OK: true, ErrorCode: "KEY_NOT_FOUND", Fingerprint: fp}
	case sshkey.ErrInvalidUser:
		return errResp("INVALID_USERNAME", err.Error())
	case sshkey.ErrInvalidPubkey:
		return errResp("INVALID_PUBKEY", err.Error())
	case sshkey.ErrBadOwner:
		return errResp("INVALID_USERNAME", "unsafe home directory ownership")
	default:
		// Don't leak internal store error detail to the client; surface a
		// fixed message. The real error is still in the server log / audit.
		return errResp("INTERNAL", "internal error")
	}
}

// errResp is a shorthand failure response.
func errResp(code, msg string) keyResponse {
	return keyResponse{OK: false, ErrorCode: code, ErrorMessage: msg}
}

// writeJSON sets the JSON content type and encodes v at the given status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// clientInfoFromRequest extracts CN + serial from the verified client cert.
// Returns empty strings when no peer certificate is present (e.g. in unit
// tests); in production internal/mtls guarantees a verified client cert.
func clientInfoFromRequest(r *http.Request) (cn, serial string) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", ""
	}
	leaf := r.TLS.PeerCertificates[0]
	return leaf.Subject.CommonName, leaf.SerialNumber.String()
}
