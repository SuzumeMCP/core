package mcpentry

import (
	"sort"
	"strings"

	"github.com/SuzumeMCP/server/internal/core"
)

// Tool is one entry of the MCP tool registry (tools/list + tools/call
// dispatch). The registry is static and ordered: the golden tools/list bytes
// are derived from this slice.
type Tool struct {
	Name string
	// Description is the human/LLM-facing summary of the tool.
	Description string
	// InputSchema is the JSON Schema of the tool arguments (validated by the
	// MCP entry before core.MCPCallTool runs; a violation is -32602 MC_TOL101).
	InputSchema map[string]any
	// RequiredCapabilities lists the client capabilities (clientCapabilities
	// key names) that must be declared for a tools/call of this tool; a missing
	// one is -32021 MC_PRO103 with data.requiredCapabilities.
	RequiredCapabilities []string
	// AITool marks the optional ai_* family, exposed only when
	// mcp.ai_tools_enabled (config or runtime features document) is true.
	AITool bool
}

// WireTool is the tools/list JSON shape of one tool.
type WireTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func obj(props map[string]any, required []string, additional bool) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	m["additionalProperties"] = additional
	return m
}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func idemProp() map[string]any {
	return map[string]any{
		"type": "string", "minLength": 1, "maxLength": 128,
		"pattern":     "^[A-Za-z0-9._:-]+$",
		"description": "Idempotency key: a retried change call with the same key and arguments replays the first result instead of executing twice (24 h).",
	}
}

func nodeIDProp() map[string]any {
	return map[string]any{"type": "string", "minLength": 1, "description": "Target Node id."}
}

func pathModeProp() map[string]any {
	return map[string]any{"type": "string", "enum": []any{"posix", "native"}, "description": "Path mode: posix (default; /server/... or /nodes/<node_id>/<mount>/...) or native (requires node_id)."}
}

// contentEncodingProp is the `encoding` argument of file_read / file_write /
// file_edit. It is deliberately a plain string (not a JSON Schema enum): an
// unknown charset must reach core and be refused with NP_ENC401 instead of the
// -32602 MC_TOL101 schema violation.
func contentEncodingProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

// toolDefs returns the static tool registry in golden order: common/status/
// extension, communication, files, desktop/std.* mapping, then the optional
// ai_* family.
func toolDefs() []Tool {
	t := []Tool{
		// ---- common / status / extension -------------------------------
		{
			Name:        "whoami",
			Description: "Return the calling principal's id, name, kind, status, wake_policy and grant summary.",
			InputSchema: obj(map[string]any{}, nil, false),
		},
		{
			Name:        "briefing",
			Description: "With no arguments: a snapshot of Nodes, capabilities, signs, guides and latest seq/stream_epoch. With after: the differential event feed (same cursor as GET /api/v0/events).",
			InputSchema: obj(map[string]any{
				"after":        map[string]any{"type": "integer", "minimum": 0, "description": "Return events with seq > after."},
				"stream_epoch": map[string]any{"type": "string", "maxLength": 128, "description": "Expected stream_epoch; mismatch sets resync_required."},
				"limit":        map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "Page size (1..200)."},
			}, nil, false),
		},
		{
			Name:        "check_access",
			Description: "Evaluate the multi-layer guardrails/grants/approval decision for a prospective operation without executing it.",
			InputSchema: obj(map[string]any{
				"resource":  strProp("Grant resource (for example server_file.read, node_file.read, command.run)."),
				"operation": strProp("SNP or tool operation name (for example std.shell.exec)."),
				"node_id":   strProp("Target Node id."),
				"path":      strProp("Virtual or native path to evaluate."),
				"path_mode": pathModeProp(),
				"command":   strProp("Command line for command_rules evaluation."),
			}, nil, false),
		},
		{
			Name:        "directory_list",
			Description: "List members (owner / ai / node) of this Server.",
			InputSchema: obj(map[string]any{}, nil, false),
		},
		{
			Name:        "node_sign_set",
			Description: "Set the usage sign of a Node: free, in_use or forbidden.",
			InputSchema: obj(map[string]any{
				"node_id":    nodeIDProp(),
				"state":      map[string]any{"type": "string", "enum": []any{"free", "in_use", "forbidden"}, "description": "Sign state to set."},
				"expires_at": map[string]any{"type": "integer", "minimum": 0, "description": "Optional expiry (Unix seconds)."},
			}, []string{"node_id", "state"}, false),
		},
		{
			Name:        "jobs_list",
			Description: "List the caller's asynchronous jobs newest first.",
			InputSchema: obj(map[string]any{
				"state":   strProp("Optional job state filter."),
				"node_id": strProp("Optional Node id filter."),
				"limit":   map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum rows (1..200)."},
			}, nil, false),
		},
		{
			Name:        "job_get",
			Description: "Get the state and output of one of the caller's jobs.",
			InputSchema: obj(map[string]any{"job_id": strProp("Job id.")}, []string{"job_id"}, false),
		},
		{
			Name:        "job_cancel",
			Description: "Request cancellation of one of the caller's cancellable jobs.",
			InputSchema: obj(map[string]any{
				"job_id": strProp("Job id."),
				"reason": strProp("Optional cancellation reason."),
			}, []string{"job_id"}, false),
		},
		{
			Name:        "approvals_list",
			Description: "List the caller's approval requests and their results.",
			InputSchema: obj(map[string]any{"status": strProp("Optional approval status filter.")}, nil, false),
		},
		{
			Name:        "approval_get",
			Description: "Get the details and state of one of the caller's approval requests.",
			InputSchema: obj(map[string]any{"approval_id": strProp("Approval id.")}, []string{"approval_id"}, false),
		},
		{
			Name:        "guides_list",
			Description: "List approved guides (standard; always exposed).",
			InputSchema: obj(map[string]any{}, nil, false),
		},
		{
			Name:        "guide_get",
			Description: "Get the body of one approved guide.",
			InputSchema: obj(map[string]any{"guide_id": strProp("Guide id.")}, []string{"guide_id"}, false),
		},
		{
			Name:        "guide_propose",
			Description: "Propose a new guide or an update to an existing approved guide.",
			InputSchema: obj(map[string]any{
				"guide_id": strProp("Existing guide id when proposing an update."),
				"title":    map[string]any{"type": "string", "minLength": 1, "maxLength": 200, "description": "Proposal title."},
				"body":     map[string]any{"type": "string", "description": "Proposal body."},
			}, []string{"title", "body"}, false),
		},
		{
			Name:        "guide_proposals_list",
			Description: "List the caller's guide proposals.",
			InputSchema: obj(map[string]any{"status": strProp("Optional proposal status filter.")}, nil, false),
		},
		{
			Name:        "guide_proposal_get",
			Description: "Get the details of one of the caller's guide proposals.",
			InputSchema: obj(map[string]any{"proposal_id": strProp("Proposal id.")}, []string{"proposal_id"}, false),
		},
		{
			Name:        "node_ops",
			Description: "List the declared operations (dev.* / x.* and std.*) of a Node with input_schema, risk and exclusive group.",
			InputSchema: obj(map[string]any{"node_id": nodeIDProp()}, []string{"node_id"}, false),
		},
		{
			Name:        "node_call",
			Description: "Execute a declared dev.* / x.* operation on a Node through jobs.Enqueue (guardrails evaluated per node_id+op; long jobs return job_id; large output returns $suzume_ref).",
			InputSchema: obj(map[string]any{
				"node_id":         nodeIDProp(),
				"op":              map[string]any{"type": "string", "minLength": 3, "description": "Operation name (for example dev.acme.echo or x.acme.echo)."},
				"args":            map[string]any{"type": "object", "description": "Operation arguments validated against the declared input_schema."},
				"timeout_ms":      map[string]any{"type": "integer", "minimum": 1, "maximum": 86400000, "description": "Job timeout in milliseconds (default 60000)."},
				"async":           map[string]any{"type": "boolean", "description": "Return the job id immediately."},
				"idempotency_key": idemProp(),
			}, []string{"node_id", "op"}, false),
		},

		// ---- communication ---------------------------------------------
		{
			Name:        "mail_list",
			Description: "List internal mail visible to the caller.",
			InputSchema: obj(map[string]any{
				"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum messages (1..200)."},
			}, nil, false),
		},
		{
			Name:        "mail_get",
			Description: "Get one internal mail message.",
			InputSchema: obj(map[string]any{"mail_id": strProp("Mail id.")}, []string{"mail_id"}, false),
		},
		{
			Name:        "mail_send",
			Description: "Send an internal mail message (accepts idempotency_key).",
			InputSchema: obj(map[string]any{
				"to":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1, "maxItems": 50, "description": "Recipient principal ids or names."},
				"subject":         map[string]any{"type": "string", "minLength": 1, "maxLength": 512, "description": "Mail subject."},
				"body":            map[string]any{"type": "string", "description": "Mail body (UTF-8)."},
				"urgency":         map[string]any{"type": "string", "enum": []any{"low", "normal", "high", "urgent"}, "description": "Urgency."},
				"notify":          map[string]any{"type": "object", "description": "Optional notify object."},
				"refs":            map[string]any{"type": "object", "description": "Optional refs object."},
				"thread_id":       strProp("Optional Board thread id."),
				"attachment_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Attachment ids to link."},
				"idempotency_key": idemProp(),
			}, []string{"to", "subject", "body"}, false),
		},
		{
			Name:        "board_threads_list",
			Description: "List shared Board threads.",
			InputSchema: obj(map[string]any{
				"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum threads (1..200)."},
			}, nil, false),
		},
		{
			Name:        "board_thread_get",
			Description: "Get one Board thread with its posts.",
			InputSchema: obj(map[string]any{"thread_id": strProp("Thread id.")}, []string{"thread_id"}, false),
		},
		{
			Name:        "board_thread_create",
			Description: "Create a Board thread (accepts idempotency_key).",
			InputSchema: obj(map[string]any{
				"title":           map[string]any{"type": "string", "minLength": 1, "maxLength": 256, "description": "Thread title."},
				"body":            map[string]any{"type": "string", "description": "Optional first post body."},
				"idempotency_key": idemProp(),
			}, []string{"title"}, false),
		},
		{
			Name:        "board_post_create",
			Description: "Reply to a Board thread (accepts idempotency_key).",
			InputSchema: obj(map[string]any{
				"thread_id":       strProp("Thread id."),
				"body":            map[string]any{"type": "string", "minLength": 1, "description": "Post body."},
				"idempotency_key": idemProp(),
			}, []string{"thread_id", "body"}, false),
		},

		// ---- files ------------------------------------------------------
		{
			Name:        "file_list",
			Description: "List a folder under /server (server_file.read) or a Node mount under /nodes/<node_id>/<mount>/... (std.fs.list via jobs.Enqueue).",
			InputSchema: obj(map[string]any{
				"path":      strProp("Folder path (/server/... default /server, or /nodes/<node_id>/<mount>/...)."),
				"node_id":   strProp("Node id (with path_mode native or /nodes paths)."),
				"path_mode": pathModeProp(),
				"cursor":    strProp("Opaque continuation cursor (Node listing)."),
				"limit":     map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum entries."},
			}, nil, false),
		},
		{
			Name:        "file_stat",
			Description: "Get metadata of a file or folder (/server/... or Node path mapped to std.fs.stat).",
			InputSchema: obj(map[string]any{
				"path":      strProp("Path (/server/... or /nodes/<node_id>/<mount>/...)."),
				"node_id":   strProp("Node id (with path_mode native)."),
				"path_mode": pathModeProp(),
			}, []string{"path"}, false),
		},
		{
			Name:        "file_read",
			Description: "Read a file by byte range (offset/length) or by 1-based line range (line_start/line_count), with optional content encoding (utf8, utf8_bom, utf16le, utf16be, cp932, shift_jis [alias of cp932] or base64 for raw bytes). /server/... reads the CAS; Node paths map to std.fs.read and accept only offset/length and encoding=base64.",
			InputSchema: obj(map[string]any{
				"path":       strProp("File path (/server/... or /nodes/<node_id>/<mount>/...)."),
				"node_id":    strProp("Node id (with path_mode native)."),
				"path_mode":  pathModeProp(),
				"offset":     map[string]any{"type": "integer", "minimum": 0, "description": "Byte offset (default 0). Cannot be combined with line_start/line_count."},
				"length":     map[string]any{"type": "integer", "minimum": 1, "description": "Byte length to return. Cannot be combined with line_start/line_count."},
				"line_start": map[string]any{"type": "integer", "description": "1-based first line to return (must be >= 1; a smaller value is 400 SV_REQ102). Cannot be combined with offset/length (also SV_REQ102)."},
				"line_count": map[string]any{"type": "integer", "description": "Number of lines to return starting at line_start (must be >= 1; SV_REQ102 otherwise). Default: to the end of the file. Cannot be combined with offset/length."},
				"encoding":   contentEncodingProp("Content encoding: utf8, utf8_bom, utf16le, utf16be, cp932, shift_jis (alias of cp932) or base64 (raw bytes, no conversion). Omit for the default (utf8 text, or content_base64 for binary). Unknown encodings return NP_ENC401; strict conversion failures return NP_ENC402."),
			}, []string{"path"}, false),
		},
		{
			Name:        "file_write",
			Description: "Create, overwrite or append a file (/server maps to the CAS; Node paths map to std.fs.write; accepts if_match, encoding and idempotency_key).",
			InputSchema: obj(map[string]any{
				"path":            strProp("File path (/server/... or /nodes/<node_id>/<mount>/...)."),
				"content":         map[string]any{"type": "string", "description": "File content (UTF-8 text or binary string; with encoding=base64, base64 text decoded to raw bytes)."},
				"mode":            map[string]any{"type": "string", "enum": []any{"create", "overwrite", "append"}, "description": "Write mode (default overwrite)."},
				"encoding":        contentEncodingProp("Content encoding used to store content: utf8, utf8_bom, utf16le, utf16be, cp932, shift_jis (alias of cp932) or base64 (content is base64 text decoded to raw bytes). Omit to store content as UTF-8 / raw bytes. Unknown encodings return NP_ENC401; strict conversion failures return NP_ENC402."),
				"if_match":        strProp("CAS precondition (SHA-256, ETag or version)."),
				"mime_type":       strProp("Optional MIME type override."),
				"node_id":         strProp("Node id (with path_mode native)."),
				"path_mode":       pathModeProp(),
				"idempotency_key": idemProp(),
			}, []string{"path", "content"}, false),
		},
		{
			Name:        "file_edit",
			Description: "Replace one exact occurrence of old_string with new_string in a text file (accepts encoding, if_match and idempotency_key). Node paths follow std.fs.read -> Server-side diff -> std.fs.write + if_match through the job queue.",
			InputSchema: obj(map[string]any{
				"path":            strProp("File path (/server/... or /nodes/...)."),
				"old_string":      map[string]any{"type": "string", "minLength": 1, "description": "Exact text to replace (must match once). With encoding=base64, base64-encoded raw bytes."},
				"new_string":      map[string]any{"type": "string", "description": "Replacement text. With encoding=base64, base64-encoded raw bytes."},
				"encoding":        contentEncodingProp("Character encoding of the file and of old_string/new_string: utf8, utf8_bom, utf16le, utf16be, cp932, shift_jis (alias of cp932); base64 treats old_string/new_string as base64-encoded raw bytes. Omit for UTF-8 text. Unknown encodings return NP_ENC401; strict conversion failures return NP_ENC402."),
				"if_match":        strProp("CAS precondition."),
				"node_id":         strProp("Node id (with path_mode native)."),
				"path_mode":       pathModeProp(),
				"idempotency_key": idemProp(),
			}, []string{"path", "old_string", "new_string"}, false),
		},
		{
			Name:        "file_mkdir",
			Description: "Create a folder (/server/... folder row; Node paths map to std.fs.mkdir).",
			InputSchema: obj(map[string]any{
				"path":      strProp("Folder path."),
				"parents":   map[string]any{"type": "boolean", "description": "Create missing ancestors."},
				"node_id":   strProp("Node id (with path_mode native)."),
				"path_mode": pathModeProp(),
			}, []string{"path"}, false),
		},
		{
			Name:        "file_copy",
			Description: "Copy a /server file to another /server path (accepts overwrite and idempotency_key).",
			InputSchema: obj(map[string]any{
				"src":             strProp("Source /server path."),
				"dst":             strProp("Destination /server path."),
				"overwrite":       map[string]any{"type": "boolean", "description": "Replace an existing destination."},
				"idempotency_key": idemProp(),
			}, []string{"src", "dst"}, false),
		},
		{
			Name:        "file_move",
			Description: "Move/rename a file (/server paths; Node paths on the same Node map to std.fs.move; accepts idempotency_key).",
			InputSchema: obj(map[string]any{
				"src":             strProp("Source path."),
				"dst":             strProp("Destination path."),
				"overwrite":       map[string]any{"type": "boolean", "description": "Replace an existing destination."},
				"idempotency_key": idemProp(),
			}, []string{"src", "dst"}, false),
		},
		{
			Name:        "file_delete",
			Description: "Delete a file (/server matches std.fs.delete; Node paths map to std.fs.delete; accepts idempotency_key).",
			InputSchema: obj(map[string]any{
				"path":            strProp("File path."),
				"node_id":         strProp("Node id (with path_mode native)."),
				"path_mode":       pathModeProp(),
				"idempotency_key": idemProp(),
			}, []string{"path"}, false),
		},
		{
			Name:        "file_search",
			Description: "Search /server file names and paths (server-side processing).",
			InputSchema: obj(map[string]any{
				"query":  map[string]any{"type": "string", "minLength": 1, "description": "Case-insensitive substring."},
				"folder": strProp("Folder to search (default /server)."),
				"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum results."},
			}, []string{"query"}, false),
		},
		{
			Name:        "file_archive",
			Description: "Create a zip archive of /server paths as a new CAS blob.",
			InputSchema: obj(map[string]any{
				"paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1, "description": "Virtual /server paths (files or folders)."},
			}, []string{"paths"}, false),
		},
		{
			Name:        "file_extract",
			Description: "Extract a CAS zip archive into /server (zip slip and zip bomb defenses apply).",
			InputSchema: obj(map[string]any{
				"sha256": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "CAS blob SHA-256 of the archive."},
				"folder": strProp("Destination folder under /server (default /server/extracted)."),
			}, []string{"sha256"}, false),
		},
		{
			Name:        "file_probe",
			Description: "Lightweight metadata probe of a CAS blob (by sha256 or /server path).",
			InputSchema: obj(map[string]any{
				"sha256": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "CAS blob SHA-256."},
				"path":   strProp("/server path (used when sha256 is omitted)."),
			}, nil, false),
		},
		{
			Name:        "file_versions",
			Description: "List the generations of a /server logical file (by file_id or path).",
			InputSchema: obj(map[string]any{
				"file_id": strProp("File generation id."),
				"path":    strProp("/server path."),
			}, nil, false),
		},
		{
			Name:        "file_restore",
			Description: "Restore an older generation of a /server file as a new version.",
			InputSchema: obj(map[string]any{"file_id": strProp("Generation id to restore.")}, []string{"file_id"}, false),
		},
		{
			Name:        "file_share_create",
			Description: "Create a /f/{token} share link for a /server file (CAS only; SV_AUT204 when sharing is disabled).",
			InputSchema: obj(map[string]any{
				"file_id":         strProp("File generation id."),
				"path":            strProp("/server path (alternative to file_id)."),
				"ttl_sec":         map[string]any{"type": "integer", "minimum": 60, "maximum": 31536000, "description": "Share lifetime in seconds."},
				"max_hits":        map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum hits (default 3)."},
				"idempotency_key": idemProp(),
			}, nil, false),
		},
		{
			Name:        "file_share_list",
			Description: "List the caller's active share links (tokens are never re-shown).",
			InputSchema: obj(map[string]any{}, nil, false),
		},
		{
			Name:        "file_share_revoke",
			Description: "Revoke one of the caller's share links.",
			InputSchema: obj(map[string]any{"share_id": strProp("Share id.")}, []string{"share_id"}, false),
		},
		{
			Name:        "file_stats",
			Description: "Return storage and deduplication statistics.",
			InputSchema: obj(map[string]any{}, nil, false),
		},

		// ---- desktop / std.* mappings ----------------------------------
		{
			Name:        "command_run",
			Description: "Run a shell command on a Node (std.shell.exec; native paths only; destructive, approval-bound, idempotency_key supported).",
			InputSchema: obj(map[string]any{
				"node_id":         nodeIDProp(),
				"command":         map[string]any{"type": "string", "minLength": 1, "maxLength": 32768, "description": "Command line to execute."},
				"cwd":             strProp("Absolute native working directory."),
				"elevated":        map[string]any{"type": "boolean", "description": "Request elevated execution."},
				"env":             map[string]any{"type": "object", "description": "Environment variables."},
				"timeout_ms":      map[string]any{"type": "integer", "minimum": 1, "maximum": 86400000, "description": "Job timeout in milliseconds."},
				"idempotency_key": idemProp(),
			}, []string{"node_id", "command"}, true),
		},
		{
			Name:        "monitors_list",
			Description: "List monitors of a Node (std.desktop.monitors).",
			InputSchema: obj(map[string]any{"node_id": nodeIDProp()}, []string{"node_id"}, true),
		},
		{
			Name:        "windows_list",
			Description: "List windows of a Node (std.desktop.windows).",
			InputSchema: obj(map[string]any{"node_id": nodeIDProp()}, []string{"node_id"}, true),
		},
		{
			Name:        "window_elements",
			Description: "List UI elements of a Node window (std.desktop.elements).",
			InputSchema: obj(map[string]any{
				"node_id":   nodeIDProp(),
				"window_id": strProp("Target window id."),
			}, []string{"node_id"}, true),
		},
		{
			Name:        "screenshot",
			Description: "Capture a screenshot on a Node (std.desktop.screenshot). Returns the job and, once delivered, the stored /server/screenshots/<node_id>/... path; never a URL. fps must be 1..10 for live captures.",
			InputSchema: obj(map[string]any{
				"node_id":         nodeIDProp(),
				"window_id":       strProp("Window id for a window capture."),
				"screen":          strProp("Screen target (screen, screen:all or monitor:<n>)."),
				"live":            map[string]any{"type": "boolean", "description": "Stream live frames."},
				"fps":             map[string]any{"type": "integer", "minimum": 1, "maximum": 10, "description": "Live frame rate 1..10."},
				"max_frames":      map[string]any{"type": "integer", "minimum": 1, "description": "Live frame cap."},
				"timeout_ms":      map[string]any{"type": "integer", "minimum": 1, "maximum": 86400000, "description": "Job timeout in milliseconds."},
				"idempotency_key": idemProp(),
			}, []string{"node_id"}, true),
		},
		{
			Name:        "window_state",
			Description: "Change the state of a Node window (std.desktop.window).",
			InputSchema: obj(map[string]any{
				"node_id":   nodeIDProp(),
				"window_id": strProp("Target window id."),
			}, []string{"node_id"}, true),
		},
		{
			Name:        "window_input",
			Description: "Send input to a window (window_id -> std.input.send) or explicitly to a screen target (screen/screen:all/monitor:<n> -> std.input.send_screen; separate grants and approvals, no implicit screen fallback).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"node_id":         nodeIDProp(),
					"window_id":       map[string]any{"type": "string", "minLength": 1, "description": "Target window id (std.input.send)."},
					"screen":          map[string]any{"type": "string", "pattern": "^(screen|screen:all|monitor:(0|[1-9][0-9]*))$", "description": "Explicit screen target (std.input.send_screen)."},
					"capture_id":      strProp("Capture id whose rect defines coordinates."),
					"element_id":      strProp("Element id within the window."),
					"actions":         map[string]any{"type": "array", "minItems": 1, "maxItems": 100, "description": "Input actions."},
					"coord_mode":      map[string]any{"type": "string", "enum": []any{"pixel", "normalized"}, "description": "Coordinate mode."},
					"timeout_ms":      map[string]any{"type": "integer", "minimum": 1, "maximum": 86400000, "description": "Job timeout in milliseconds."},
					"idempotency_key": idemProp(),
				},
				"required": []any{"node_id", "actions"},
				"anyOf": []any{
					map[string]any{"required": []any{"window_id"}},
					map[string]any{"required": []any{"screen"}},
				},
				"additionalProperties": true,
			},
		},
		{
			Name:        "clipboard_get",
			Description: "Read the clipboard of a Node (std.clipboard.get).",
			InputSchema: obj(map[string]any{"node_id": nodeIDProp()}, []string{"node_id"}, true),
		},
		{
			Name:        "clipboard_set",
			Description: "Write the clipboard of a Node (std.clipboard.set).",
			InputSchema: obj(map[string]any{"node_id": nodeIDProp()}, []string{"node_id"}, true),
		},
		{
			Name:        "kvm_power",
			Description: "Power-control a Node through its KVM (std.kvm.power; destructive, approval-bound).",
			InputSchema: obj(map[string]any{"node_id": nodeIDProp()}, []string{"node_id"}, true),
		},
		{
			Name:        "model_list",
			Description: "List models available on a Node (std.model.list).",
			InputSchema: obj(map[string]any{"node_id": nodeIDProp()}, []string{"node_id"}, true),
		},
		{
			Name:        "model_generate",
			Description: "Run model generation on a Node (std.model.generate).",
			InputSchema: obj(map[string]any{"node_id": nodeIDProp()}, []string{"node_id"}, true),
		},

		// ---- optional ai_* tools (mcp.ai_tools_enabled) ----------------
		{
			Name:        "ai_models_list",
			Description: "[optional ai_*] List configured AI models.",
			InputSchema: obj(map[string]any{}, nil, true),
			AITool:      true,
		},
		{
			Name:        "ai_task",
			Description: "[optional ai_*] Submit an AI task; requires the client sampling capability.",
			InputSchema: obj(map[string]any{
				"prompt":  map[string]any{"type": "string", "minLength": 1, "description": "Task prompt."},
				"model":   strProp("Optional model name."),
				"node_id": strProp("Optional Node id."),
			}, []string{"prompt"}, true),
			RequiredCapabilities: []string{"sampling"},
			AITool:               true,
		},
		{
			Name:        "ai_tasks_list",
			Description: "[optional ai_*] List AI tasks.",
			InputSchema: obj(map[string]any{}, nil, true),
			AITool:      true,
		},
		{
			Name:        "ai_result",
			Description: "[optional ai_*] Fetch an AI task result.",
			InputSchema: obj(map[string]any{
				"task_id": map[string]any{"type": "string", "minLength": 1, "description": "Task id."},
			}, []string{"task_id"}, true),
			AITool: true,
		},
	}
	return t
}

// devToolName maps an experimental operation name (dev.*) to its dev_-prefixed
// MCP tool name: "dev.acme.echo" -> "dev_acme_echo".
func devToolName(op string) string {
	rest := strings.TrimPrefix(op, "dev.")
	rest = strings.ReplaceAll(rest, ".", "_")
	rest = strings.ReplaceAll(rest, "-", "_")
	return "dev_" + rest
}

// devToolDefs builds the tools/list entries for enabled experimental dev.*
// operations (experimental_features[op] == true).
func devToolDefs(ops []string) []Tool {
	out := make([]Tool, 0, len(ops))
	for _, op := range ops {
		out = append(out, Tool{
			Name:        devToolName(op),
			Description: "[experimental " + op + "] Call the Node operation " + op + " through node_call semantics (node_id and args).",
			InputSchema: obj(map[string]any{
				"node_id":         nodeIDProp(),
				"args":            map[string]any{"type": "object", "description": "Operation arguments."},
				"timeout_ms":      map[string]any{"type": "integer", "minimum": 1, "maximum": 86400000, "description": "Job timeout in milliseconds."},
				"async":           map[string]any{"type": "boolean", "description": "Return the job id immediately."},
				"idempotency_key": idemProp(),
			}, []string{"node_id"}, false),
		})
	}
	return out
}

// aliasToolDefs builds the tools/list entries for the registered x.* MCP
// aliases, sorted by alias name so the list is deterministic. Each alias is
// exposed as a short-name tool with node_call semantics: the alias supplies
// the operation (and node_id when it names one), so node_id is required in
// the arguments only when the alias has none. Names colliding with a built-in
// tool or the reserved dev_ prefix are skipped so an alias can never overwrite
// another tool.
func aliasToolDefs(aliases []core.MCPAliasView, taken map[string]bool) []Tool {
	if len(aliases) == 0 {
		return nil
	}
	sorted := make([]core.MCPAliasView, len(aliases))
	copy(sorted, aliases)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Alias < sorted[j].Alias })
	out := make([]Tool, 0, len(sorted))
	seen := make(map[string]bool, len(taken)+len(sorted))
	for name := range taken {
		seen[name] = true
	}
	for _, al := range sorted {
		name := strings.TrimSpace(al.Alias)
		op := strings.TrimSpace(al.Operation)
		if name == "" || op == "" || seen[name] || strings.HasPrefix(name, "dev_") {
			continue
		}
		seen[name] = true
		props := map[string]any{
			"args":            map[string]any{"type": "object", "description": "Operation arguments."},
			"timeout_ms":      map[string]any{"type": "integer", "minimum": 1, "maximum": 86400000, "description": "Job timeout in milliseconds (default 60000)."},
			"async":           map[string]any{"type": "boolean", "description": "Return the job id immediately."},
			"idempotency_key": idemProp(),
		}
		var required []string
		if strings.TrimSpace(al.NodeID) == "" {
			props["node_id"] = nodeIDProp()
			required = []string{"node_id"}
		}
		desc := strings.TrimSpace(al.Description)
		if desc == "" {
			desc = "Call the Node operation " + op + " through node_call semantics (node_id and args)."
		} else {
			desc = "[" + op + "] " + desc
		}
		out = append(out, Tool{
			Name:        name,
			Description: desc,
			InputSchema: obj(props, required, false),
		})
	}
	return out
}

// exposedTools returns the tools visible for the current feature state in
// golden order: standard tools, then optional ai_* (when enabled), then
// dev_* (enabled experimental operations, sorted), then registered x.*
// aliases (sorted by alias name). Aliases that collide with any built-in
// tool name (standard or optional ai_*) or the reserved dev_ prefix are
// ignored.
func exposedTools(aiEnabled bool, devOps []string, aliases []core.MCPAliasView) []Tool {
	base := toolDefs()
	out := make([]Tool, 0, len(base)+len(devOps)+len(aliases))
	taken := make(map[string]bool, len(base))
	for _, t := range base {
		// Every fixed tool name is reserved, including ai_* tools that are
		// hidden while mcp.ai_tools_enabled is false.
		taken[t.Name] = true
		if t.AITool && !aiEnabled {
			continue
		}
		out = append(out, t)
	}
	dev := devToolDefs(devOps)
	for _, t := range dev {
		taken[t.Name] = true
	}
	out = append(out, dev...)
	out = append(out, aliasToolDefs(aliases, taken)...)
	return out
}

// wireTools converts the exposed tools into the tools/list JSON array.
func wireTools(tools []Tool) []WireTool {
	out := make([]WireTool, 0, len(tools))
	for _, t := range tools {
		out = append(out, WireTool{Name: t.Name, Description: t.Description, InputSchema: t.InputSchema})
	}
	return out
}

// findTool looks up an exposed tool by name.
func findTool(tools []Tool, name string) (Tool, bool) {
	for _, t := range tools {
		if t.Name == name {
			return t, true
		}
	}
	return Tool{}, false
}

// devOpFor returns the originating dev.* operation for a dev_ tool name.
func devOpFor(devOps []string, name string) (string, bool) {
	if !strings.HasPrefix(name, "dev_") {
		return "", false
	}
	for _, op := range devOps {
		if devToolName(op) == name {
			return op, true
		}
	}
	return "", false
}
