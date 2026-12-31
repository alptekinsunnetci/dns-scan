// Package errs defines the sentinel errors shared across modules.
package errs

import "errors"

var (
	// ErrInvalidDomain is returned for input that is not a usable domain name.
	ErrInvalidDomain = errors.New("invalid domain name")
	// ErrNotAuthorized is returned when an active operation lacks confirmation
	// that the user may assess the target.
	ErrNotAuthorized = errors.New("scan is not authorized for this domain")
	// ErrNoResolvers is returned when no usable resolver remains.
	ErrNoResolvers = errors.New("no usable resolver configured")
	// ErrNotFound is returned when a stored object does not exist.
	ErrNotFound = errors.New("not found")
	// ErrBadResponse is returned for malformed or mismatched DNS responses.
	ErrBadResponse = errors.New("malformed DNS response")
)
