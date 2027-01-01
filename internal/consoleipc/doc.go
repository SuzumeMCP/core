// Package consoleipc is the L4 local Console IPC server:
// /run/suzumemcp/console.sock (mode 0600, SO_PEERCRED uid check) and the
// local admin operations that delegate to the same core use cases as the
// Console API (admin recover, OAuth code approve/deny, DCR pending/approve/deny).
//
// Dependencies: core, consoleauth, oauth (L0-L3). It never listens on TCP:
// the only listener is a Unix domain socket.
//
// # Socket
//
// The socket path defaults to /run/suzumemcp/console.sock (config
// console.socket_path, flag --socket). Its directory is created with mode
// 0750 and the socket with mode 0600 (both owned by the service OS user,
// normally suzumemcp). On startup an existing socket is re-created only after
// confirming it is a socket owned by the current process; a symbolic link or a
// non-socket file at that path is refused. On Linux SO_PEERCRED supplies the
// peer UID of every connection; only the service user's own UID (the current
// process EUID) and root (uid 0) are accepted. Any other peer is answered
// 403 Forbidden with {"error":"EPERM"} (errors.Is(err, syscall.EPERM) holds for
// the internal error). There is no session: authentication is the peer UID
// alone.
//
// # Local management protocol (HTTP over the Unix socket, JSON)
//
// Every request and response is JSON (Content-Type: application/json). Errors
// use the shared error catalog shape ({"code","name","http_status",...}) and
// the same codes as the Console API.
//
//	POST /v0/admin/recover
//	     body: {"principal_id": "owner_..."}
//	     Revokes every Console session and every access/refresh token of the
//	     principal and records audit recovery_via_cli (actor_type "cli").
//	     response 200: {"principal_id","tokens_revoked","sessions_revoked","action":"recovery_via_cli"}
//
//	POST /v0/oauth/code/approve
//	POST /v0/oauth/code/deny
//	     body: {"request_id": "oar_...", "code": "12345678" (optional, instead of request_id),
//	            "acknowledge_redirect_host": false, "reason": "", "principal_id": "owner_..." (optional)}
//	     Same state transitions and audit actions (oauth.code.approved /
//	     oauth.code.denied) as POST /console/v0/oauth/code/decide. When
//	     principal_id is omitted the approval is attributed to the single
//	     active Console administrator (decided_by); zero or several active
//	     administrators require an explicit principal_id (400 SV_REQ102).
//	     response 200: oauth.DecideResult (same JSON as the Console API).
//
//	GET  /v0/oauth/dcr/pending
//	     response 200: JSON array of oauth.DCRClientView (same as the Console API).
//
//	POST /v0/oauth/dcr/{client_id}/approve
//	     body: {} (optional)
//	     response 200: oauth.DCRClientView approved (approved_by = OS user name).
//
//	POST /v0/oauth/dcr/{client_id}/deny
//	     body: {"reason": ""} (optional)
//	     response 200: {"client_id","status":"denied","deleted":true}
//
// Audit: every operation records actor_type "cli" and actor_id = the OS user
// name of the socket peer (falling back to "uid:<uid>"). Plaintext 8-digit
// codes, tokens and secrets are never written to the audit log or any log.
package consoleipc
