package store

import (
	"context"
	"time"
)

// StoppedRun is a run an approver or administrator stopped (Phase 57).
type StoppedRun struct {
	RunID     string    `json:"run"`
	StoppedBy string    `json:"stopped_by"`
	Reason    string    `json:"reason"`
	StoppedAt time.Time `json:"stopped_at"`
}

// RunStopStore keeps the stopped runs.
type RunStopStore interface {
	// StopRun records a stop; ErrConflict when the run is stopped already.
	StopRun(ctx context.Context, r *StoppedRun) error
	// GetStoppedRun is ErrNotFound for a run nobody stopped.
	GetStoppedRun(ctx context.Context, runID string) (*StoppedRun, error)
	// ListStoppedRuns lists every stopped run, newest first.
	ListStoppedRuns(ctx context.Context) ([]StoppedRun, error)
	// UnstopRun takes a stop back: only for a stop whose record could not be
	// written. ErrNotFound when the run is not stopped.
	UnstopRun(ctx context.Context, runID string) error
}

// SubjectSignal is what an issuer said about one of its subjects through
// the OpenID Shared Signals Framework (Phase 57): tokens issued before
// NotBefore are refused; Disabled refuses the subject until it is enabled;
// Purged refuses it for good.
type SubjectSignal struct {
	Issuer    string     `json:"issuer"`
	Subject   string     `json:"subject"`
	NotBefore *time.Time `json:"not_before,omitempty"`
	Disabled  bool       `json:"disabled"`
	Purged    bool       `json:"purged"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// Refuses reports whether a token of the subject issued at iat (zero when
// the token carries none) is refused under the signal.
func (s *SubjectSignal) Refuses(iat time.Time) bool {
	switch {
	case s == nil:
		return false
	case s.Purged, s.Disabled:
		return true
	case s.NotBefore != nil:
		return iat.IsZero() || iat.Before(*s.NotBefore)
	}
	return false
}

// SignalStore keeps what issuers said about their subjects, and the
// Security Event Tokens already acted on.
type SignalStore interface {
	// SpendSET records a SET's jti as acted on; ErrConflict when it was.
	SpendSET(ctx context.Context, issuer, jti string, at time.Time) error
	// ForgetSET gives a jti back: only for a SET whose record could not be
	// written, so that its retry is acted on and recorded.
	ForgetSET(ctx context.Context, issuer, jti string) error
	// SweepSpentSETs forgets the jtis seen before `before` and counts them.
	SweepSpentSETs(ctx context.Context, before time.Time) (int, error)
	// RevokeSubjectBefore refuses the subject's tokens issued before at; a
	// later revocation moves the time forward, never back.
	RevokeSubjectBefore(ctx context.Context, issuer, subject string, at time.Time) error
	// SetSubjectDisabled disables or enables the subject. Enabling a purged
	// subject changes nothing.
	SetSubjectDisabled(ctx context.Context, issuer, subject string, disabled bool) error
	// PurgeSubject refuses the subject for good.
	PurgeSubject(ctx context.Context, issuer, subject string) error
	// GetSubjectSignal is ErrNotFound for a subject nothing was said about.
	GetSubjectSignal(ctx context.Context, issuer, subject string) (*SubjectSignal, error)
}
