package files

// File is one row of the files table (one generation of a logical file).
type File struct {
	ID         string `json:"id"`
	LogicalID  string `json:"logical_id"`
	Version    int    `json:"version"`
	IsLatest   bool   `json:"is_latest"`
	FolderPath string `json:"folder_path"`
	Name       string `json:"name"`
	Path       string `json:"path"`
	BlobSHA256 string `json:"blob_sha256"`
	Size       int64  `json:"size"`
	MimeType   string `json:"mime_type"`
	LineCount  *int   `json:"line_count,omitempty"`
	OwnerID    string `json:"owner_id"`
	CreatedAt  int64  `json:"created_at"`
	UpdatedAt  int64  `json:"updated_at"`
	DeletedAt  *int64 `json:"deleted_at,omitempty"`
}

// Blob is one row of the blobs table.
type Blob struct {
	SHA256         string `json:"sha256"`
	Size           int64  `json:"size"`
	RefCount       int    `json:"ref_count"`
	CreatedAt      int64  `json:"created_at"`
	LastAccessedAt *int64 `json:"last_accessed_at,omitempty"`
	Path           string `json:"-"`
}

// Stats is the files/storage summary returned by GET /console/v0/files/stats.
type Stats struct {
	StorageUsedBytes    int64 `json:"storage_used_bytes"`
	StorageMaxBytes     int64 `json:"storage_max_bytes"`
	BlobBytes           int64 `json:"blob_bytes"`
	UploadReservedBytes int64 `json:"upload_reserved_bytes"`
	BlobCount           int   `json:"blob_count"`
	FileCount           int   `json:"file_count"`
	VersionCount        int   `json:"version_count"`
	FolderCount         int   `json:"folder_count"`
	ShareCount          int   `json:"share_count"`
	ActiveShareCount    int   `json:"active_share_count"`
	OpenUploadCount     int   `json:"open_upload_count"`
	ScreenshotCount     int   `json:"screenshot_count"`
	ScreenshotBytes     int64 `json:"screenshot_bytes"`
	ScreenshotMaxBytes  int64 `json:"screenshot_max_bytes"`
	ScreenshotMaxCount  int   `json:"screenshot_max_count"`
	ScreenshotTTLSec    int64 `json:"screenshot_ttl_sec"`
}

// WriteInput is the input of WriteFile (create or new version).
type WriteInput struct {
	PrincipalID string
	// Path is the virtual path; server writes must be under /server.
	Path string
	// Content is the UTF-8 / binary payload.
	Content []byte
	// IfMatch is an optional CAS precondition (SV_FIL402 on mismatch).
	IfMatch string
	// MimeType overrides content-type detection when non-empty.
	MimeType string
	// Append appends Content to the existing file instead of replacing it,
	// preserving the detected charset / BOM / CRLF line endings.
	Append bool
	// Mode / NodeID / PathStyle drive ValidatePath.
	Mode          string
	NodeID        string
	PathStyle     string
	CaseSensitive bool
}

// ListFilter narrows ListFiles.
type ListFilter struct {
	Folder         string
	IncludeDeleted bool
	Limit          int
}

// VersionView is a file generation listed by Versions.
type VersionView struct {
	File
	SHA256 string `json:"sha256"`
	ETag   string `json:"etag"`
}

// ETag returns the strong ETag of a file generation (quoted blob sha).
func (f File) ETag() string { return `"` + f.BlobSHA256 + `"` }
