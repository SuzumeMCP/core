package snp

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
)

// RFC 9530 Content-Digest support for SNP v0.2.0 (§4): every request and
// every non-204 response with a body carries `Content-Digest: sha-256=:<b64>:`,
// and the digest is verified unconditionally (never "verify only if present")
// whenever a body is present.
const (
	// HeaderContentDigest is the RFC 9530 field name.
	HeaderContentDigest = "Content-Digest"
	// DigestAlgSHA256 is the required digest algorithm member.
	DigestAlgSHA256 = "sha-256"
)

// EmptyBodyContentDigest is the Content-Digest value of an empty body
// (base64(SHA-256(""))).
const EmptyBodyContentDigest = "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"

// ContentDigestSHA256 returns the RFC 9530 sha-256 member value for body.
func ContentDigestSHA256(body []byte) string {
	sum := sha256.Sum256(body)
	return DigestAlgSHA256 + "=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// parseContentDigest extracts the sha-256 byte sequence from a Content-Digest
// header value. Malformed syntax, duplicate sha-256 members and non-sha-256
// algorithms are rejected; unknown members with valid syntax written by a
// future peer are ignored only when a valid sha-256 member is present.
func parseContentDigest(header string) ([]byte, bool) {
	header = strings.TrimSpace(header)
	if header == "" {
		return nil, false
	}
	var got []byte
	found := false
	for _, item := range strings.Split(header, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			return nil, false
		}
		eq := strings.IndexByte(item, '=')
		if eq <= 0 {
			return nil, false
		}
		alg := strings.ToLower(strings.TrimSpace(item[:eq]))
		val := strings.TrimSpace(item[eq+1:])
		if len(val) < 2 || val[0] != ':' || val[len(val)-1] != ':' {
			return nil, false
		}
		raw, err := base64.StdEncoding.DecodeString(val[1 : len(val)-1])
		if err != nil {
			return nil, false
		}
		if alg != DigestAlgSHA256 {
			continue // another algorithm member: ignored
		}
		if found {
			return nil, false // duplicate sha-256 member
		}
		got, found = raw, true
	}
	if !found || len(got) != sha256.Size {
		return nil, false
	}
	return got, true
}

// VerifyContentDigest enforces the RFC 9530 Content-Digest of body: the
// header must be present, carry exactly one well-formed sha-256 member and
// match sha256(body). Every failure is NP_AUT202 (SNP v0.2.0 §11: AUT202 is
// returned when "Content-Digest does not match wire octets"). detail never
// includes digests or body bytes.
func VerifyContentDigest(header string, body []byte) *errors.Error {
	sum := sha256.Sum256(body)
	return VerifyContentDigestSum(header, sum[:])
}

// VerifyContentDigestSum enforces the RFC 9530 Content-Digest against an
// already-computed SHA-256 of the wire body (used when a streaming route has
// hashed the body while writing it to storage without buffering it in
// memory). It applies exactly the same rules as VerifyContentDigest.
func VerifyContentDigestSum(header string, sha256Sum []byte) *errors.Error {
	if strings.TrimSpace(header) == "" {
		return npErr("NP_AUT202", "Content-Digest header is required and must be covered")
	}
	got, ok := parseContentDigest(header)
	if !ok {
		return npErr("NP_AUT202", "Content-Digest is malformed or lacks a single sha-256 member")
	}
	if len(sha256Sum) != sha256.Size {
		return npErr("NP_AUT202", "Content-Digest does not match the request body")
	}
	if subtle.ConstantTimeCompare(got, sha256Sum) != 1 {
		return npErr("NP_AUT202", "Content-Digest does not match the request body")
	}
	return nil
}

// npErr builds a catalog NP error with a fixed detail string.
func npErr(code, detail string) *errors.Error {
	return errors.New(code).WithDetail(detail)
}
