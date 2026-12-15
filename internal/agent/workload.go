package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
)

// Workload access, client side (API 0.18.x; docs/vi/dev/plans/agent-clients.md
// sections 4 and 7). A workload (CI job or AI agent) proves its identity with a
// token of its platform and gets a short-lived SSH certificate for one approved
// access entry. Everything the workload says is untrusted; the CA decides.

// WorkloadClass is the stable outcome of a workload command. Its number is the
// process exit status and ErrorCode is the --json error_code. Published numbers
// never change.
type WorkloadClass int

const (
	WorkloadOK           WorkloadClass = 0
	WorkloadFailed       WorkloadClass = 1  // any other failure
	WorkloadUsage        WorkloadClass = 2  // wrong command line
	WorkloadPending      WorkloadClass = 10 // waiting for an administrator's approval
	WorkloadDenied       WorkloadClass = 11 // rejected, revoked or suspended
	WorkloadExpired      WorkloadClass = 12 // expired entry, or past its review date
	WorkloadTokenError   WorkloadClass = 13 // no usable platform token or identity mismatch
	WorkloadSSHError     WorkloadClass = 14 // ssh ended with a non-zero status
	WorkloadRequestError WorkloadClass = 15 // the CA refused the request as it stands
	WorkloadRetry        WorkloadClass = 16 // try again later (rate limit, CA or network)
)

// ErrorCode is the stable --json error_code of the class.
func (c WorkloadClass) ErrorCode() string {
	switch c {
	case WorkloadOK:
		return "ok"
	case WorkloadUsage:
		return "usage"
	case WorkloadPending:
		return "pending"
	case WorkloadDenied:
		return "denied"
	case WorkloadExpired:
		return "expired"
	case WorkloadTokenError:
		return "token_error"
	case WorkloadSSHError:
		return "ssh_error"
	case WorkloadRequestError:
		return "request_error"
	case WorkloadRetry:
		return "retry_later"
	default:
		return "error"
	}
}

// WorkloadErr is an error of the workload path with its class and a translated
// message. Key is a catalog key of workload_locales; Args are inserted as
// arguments, never as a format, and must already be cleaned.
type WorkloadErr struct {
	Class WorkloadClass
	Key   string
	Args  []string
	Cause error
}

func (e *WorkloadErr) Error() string { return WorkloadText(e.Key, e.Args...) }
func (e *WorkloadErr) Unwrap() error { return e.Cause }

func workloadErr(class WorkloadClass, key string, args ...string) *WorkloadErr {
	return &WorkloadErr{Class: class, Key: key, Args: args}
}

// ClassifyWorkloadError maps any error of the workload path to a WorkloadErr.
// A CA answer is classified by its error code first, then by HTTP status.
func ClassifyWorkloadError(err error) *WorkloadErr {
	if err == nil {
		return nil
	}
	var we *WorkloadErr
	if errors.As(err, &we) {
		return we
	}
	var he *HTTPError
	if errors.As(err, &he) {
		out := classifyCAError(he)
		out.Cause = err
		return out
	}
	var ne *NetworkError
	if errors.As(err, &ne) {
		return &WorkloadErr{Class: WorkloadRetry, Key: "wl.err.network", Args: []string{Clean(ne.URL)}, Cause: err}
	}
	return &WorkloadErr{Class: WorkloadFailed, Key: "wl.err.other", Args: []string{Clean(err.Error())}, Cause: err}
}

// classifyCAError is the table of CA answers (api.ErrCode* of 0.18.x).
func classifyCAError(he *HTTPError) *WorkloadErr {
	switch he.Code {
	case api.ErrCodeWorkloadDisabled:
		return workloadErr(WorkloadFailed, "wl.err.disabled")
	case api.ErrCodeWorkloadIdentityMismatch:
		return workloadErr(WorkloadTokenError, "wl.err.identity_mismatch")
	case api.ErrCodeWorkloadTokenTooOld:
		return workloadErr(WorkloadTokenError, "wl.err.token_too_old")
	case api.ErrCodeWorkloadClaimRequired:
		return workloadErr(WorkloadTokenError, "wl.err.claim_required")
	case api.ErrCodeWorkloadSubjectForbidden:
		return workloadErr(WorkloadTokenError, "wl.err.subject_forbidden")
	case api.ErrCodeWorkloadClientReserved:
		return workloadErr(WorkloadTokenError, "wl.err.client_reserved")
	case api.ErrCodeWorkloadIssuerUnavailable:
		return workloadErr(WorkloadRetry, "wl.err.issuer_unavailable")
	case api.ErrCodeWorkloadTooManyPending:
		return workloadErr(WorkloadRetry, "wl.err.too_many_pending")
	case api.ErrCodeAccessRequestInvalid:
		return workloadErr(WorkloadRequestError, "wl.err.access_request_invalid")
	case api.ErrCodeWorkloadAccessNotFound:
		return workloadErr(WorkloadRequestError, "wl.err.access_not_found")
	case api.ErrCodeWorkloadAccessNotApproved:
		return workloadErr(WorkloadDenied, "wl.err.access_not_approved")
	case api.ErrCodeWorkloadAccessTooWeak:
		return workloadErr(WorkloadRequestError, "wl.err.access_too_weak")
	case api.ErrCodeWorkloadServerNotCovered:
		return workloadErr(WorkloadRequestError, "wl.err.server_not_covered")
	case api.ErrCodeWorkloadNotActive:
		return workloadErr(WorkloadDenied, "wl.err.not_active")
	case api.ErrCodeWorkloadNotFound:
		return workloadErr(WorkloadRequestError, "wl.err.not_registered")
	case api.ErrCodeWorkloadExists:
		return workloadErr(WorkloadRequestError, "wl.err.exists")
	case api.ErrCodeWorkloadStatusConflict:
		return workloadErr(WorkloadFailed, "wl.err.status_conflict")
	case api.ErrCodeProofInvalid, api.ErrCodeProofClockSkew, api.ErrCodeInvalidPublicKey,
		api.ErrCodeKeyTypeNotAllowed, api.ErrCodeTooManyPrincipals:
		return workloadErr(WorkloadFailed, "wl.err.client_bug", Clean(he.Code))
	case api.ErrCodeTooManyRequests:
		return workloadErr(WorkloadRetry, "wl.err.rate_limited")
	}
	switch he.Status {
	case 401:
		return workloadErr(WorkloadTokenError, "wl.err.token_rejected")
	case 429:
		return workloadErr(WorkloadRetry, "wl.err.rate_limited")
	case 502, 503, 504:
		return workloadErr(WorkloadRetry, "wl.err.ca_unavailable")
	}
	return workloadErr(WorkloadFailed, "wl.err.ca_message", Clean(he.StatusText), Clean(he.Message))
}

// CheckWorkloadState says whether a workload may get certificates at all: an
// unregistered or pending workload, a suspended one and one past its review date
// are refused before anything is signed (the CA refuses them too).
func CheckWorkloadState(w *api.WorkloadResponse, now time.Time) error {
	switch w.Status {
	case api.WorkloadStatusActive:
	case api.WorkloadStatusPending:
		return workloadErr(WorkloadPending, "wl.err.workload_pending")
	default:
		return workloadErr(WorkloadDenied, "wl.err.workload_denied")
	}
	if w.ReviewDue != nil && !now.Before(*w.ReviewDue) {
		return workloadErr(WorkloadExpired, "wl.err.review_due")
	}
	return nil
}

// CheckWorkloadAccess returns the entry named access when it can be used now.
// The entry is looked up by name in the workload's own list (the CA's answer,
// not the workload's request), so a name that is not there is a request error.
func CheckWorkloadAccess(w *api.WorkloadResponse, access string, now time.Time) (*api.WorkloadAccessResponse, error) {
	if err := CheckWorkloadState(w, now); err != nil {
		return nil, err
	}
	for i := range w.Access {
		e := &w.Access[i]
		if e.Name != access {
			continue
		}
		switch e.Status {
		case api.AccessStatusApproved:
		case api.AccessStatusPending:
			return nil, workloadErr(WorkloadPending, "wl.err.entry_pending", Clean(access))
		default:
			return nil, workloadErr(WorkloadDenied, "wl.err.entry_denied", Clean(access))
		}
		if e.ExpiresAt != nil && !now.Before(*e.ExpiresAt) {
			return nil, workloadErr(WorkloadExpired, "wl.err.entry_expired", Clean(access))
		}
		return e, nil
	}
	return nil, workloadErr(WorkloadRequestError, "wl.err.no_access", Clean(access))
}

// WorkloadStatusClass is the class of the workload as a whole (for enroll and
// status): active is OK, the rest say why nothing can be issued yet.
func WorkloadStatusClass(w *api.WorkloadResponse, now time.Time) WorkloadClass {
	if err := CheckWorkloadState(w, now); err != nil {
		var we *WorkloadErr
		if errors.As(err, &we) {
			return we.Class
		}
	}
	return WorkloadOK
}

// WorkloadKey is the ephemeral P-256 key of one run. It lives in memory only and
// is never written to disk; its certificate is what ssh uses.
type WorkloadKey struct {
	signer ssh.Signer
}

// NewWorkloadKey generates a fresh ecdsa-sha2-nistp256 key.
func NewWorkloadKey() (*WorkloadKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	return &WorkloadKey{signer: s}, nil
}

// PublicKey is the key being certified.
func (k *WorkloadKey) PublicKey() ssh.PublicKey { return k.signer.PublicKey() }

// Proof is the proof-of-possession for one sign request: the key signs
// api.WorkloadSignMessage (the message format and its vectors belong to
// internal/api; this client does not define its own).
func (k *WorkloadKey) Proof(ts int64, access string, servers []string) (string, error) {
	return api.Prove(k.signer, api.WorkloadSignMessage(ts, access, servers, k.PublicKey()))
}

// workloadEnrollFields are the keys of one --request entry, in the order they
// are shown in help.
var workloadEnrollFields = []string{"name", "server", "group", "tag", "account", "profile", "profile_version", "ttl", "expires", "cidr", "reason"}

// ParseWorkloadRequest reads one access request written as space-separated
// key=value pairs. Values may be quoted with ' or " (for example
// reason='nightly deploy'). Keys: name (required), server | group | tag (one
// target), account (required), profile, profile_version, ttl (a duration such as
// 5m, default left to the CA), expires (a duration, for a time-limited entry),
// cidr (comma-separated), reason.
func ParseWorkloadRequest(s string) (api.WorkloadAccessRequest, error) {
	var r api.WorkloadAccessRequest
	fields, err := splitWorkloadFields(s)
	if err != nil {
		return r, workloadErr(WorkloadUsage, "wl.err.request_format", Clean(s))
	}
	for _, f := range fields {
		k, v, ok := strings.Cut(f, "=")
		if !ok || k == "" {
			return r, workloadErr(WorkloadUsage, "wl.err.request_format", Clean(s))
		}
		switch k {
		case "name":
			r.Name = v
		case "server":
			r.Server = v
		case "group":
			r.ServerGroup = v
		case "tag":
			r.Tag = v
		case "account":
			r.Account = v
		case "profile":
			r.Profile = v
		case "profile_version":
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return r, workloadErr(WorkloadUsage, "wl.err.request_value", Clean(k))
			}
			r.ProfileVersion = n
		case "ttl":
			d, err := parseWorkloadDuration(v)
			if err != nil {
				return r, workloadErr(WorkloadUsage, "wl.err.request_value", Clean(k))
			}
			r.TTLSeconds = d
		case "expires":
			d, err := parseWorkloadDuration(v)
			if err != nil {
				return r, workloadErr(WorkloadUsage, "wl.err.request_value", Clean(k))
			}
			r.ExpiresInSeconds = d
		case "cidr":
			r.SourceCIDRs = append(r.SourceCIDRs, strings.Split(v, ",")...)
		case "reason":
			r.Reason = v
		default:
			return r, workloadErr(WorkloadUsage, "wl.err.request_key", Clean(k))
		}
	}
	if r.Name == "" || r.Account == "" {
		return r, workloadErr(WorkloadUsage, "wl.err.request_missing", Clean(s))
	}
	return r, nil
}

// parseWorkloadDuration accepts a plain number of seconds or a Go duration.
func parseWorkloadDuration(v string) (int, error) {
	if n, err := strconv.Atoi(v); err == nil {
		if n < 0 {
			return 0, errors.New("negative")
		}
		return n, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return 0, errors.New("bad duration")
	}
	return int(d / time.Second), nil
}

// splitWorkloadFields splits on spaces outside quotes; quotes are removed.
func splitWorkloadFields(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inField := false
	var quote rune
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
			inField = true
		case r == ' ' || r == '\t':
			if inField {
				out = append(out, cur.String())
				cur.Reset()
				inField = false
			}
		default:
			cur.WriteRune(r)
			inField = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unclosed quote")
	}
	if inField {
		out = append(out, cur.String())
	}
	return out, nil
}

// WorkloadAccessSummary is one line of an entry for people (text output).
func WorkloadAccessSummary(e api.WorkloadAccessResponse) string {
	target := e.TargetType
	if e.TargetType == "tag" {
		target = "tag=" + e.Tag
	}
	var servers []string
	for _, s := range e.Servers {
		servers = append(servers, s.Name)
	}
	profile := e.Profile
	if profile == "" {
		profile = "-"
	}
	return fmt.Sprintf("%s  %s  account=%s  profile=%s  servers=%s  [%s]",
		Clean(e.Name), Clean(target), Clean(e.Account), Clean(profile),
		Clean(strings.Join(servers, ",")), Clean(WorkloadStatusWord(e.Status)))
}

// WorkloadStatusWord shows a status in the user's language.
func WorkloadStatusWord(s string) string {
	key := "wl.status." + s
	if v := WorkloadText(key); v != key {
		return v
	}
	return Clean(s)
}
