package policy

import (
	"errors"

	"github.com/evgcorp/sshtrust/internal/api"
)

// errorCodes maps every exported refusal of this package (Err*) to the stable
// api.ErrCode* clients translate. It is the only place that decides the wire
// code of a policy refusal: the server never inspects the error text. A new
// Err* variable must be added here and to the table in errcodes_test.go (the
// test parses the package and fails when one is missing).
var errorCodes = []struct {
	err  error
	code string
}{
	// Certificate issuance (POST /v1/ssh/sign).
	{ErrNoPrincipals, api.ErrCodeNoPrincipals},
	{ErrDeviceInactive, api.ErrCodeDeviceNotActive},
	{ErrDeviceOwner, api.ErrCodeDeviceNotOwned},
	{ErrNotAttested, api.ErrCodeAttestationRequired},
	{ErrStepUp, api.ErrCodeStepUpRequired},
	{ErrKeyType, api.ErrCodeKeyTypeNotAllowed},
	// Host certificates and node endpoints.
	{ErrNotNodeIdentity, api.ErrCodeNotNodeIdentity},
	{ErrNodeSubject, api.ErrCodeNodeSubjectMismatch},
	{ErrUnknownNode, api.ErrCodeNodeUnknown},
	{ErrNoHostnames, api.ErrCodeNoHostnames},
	{ErrTooManyHostnames, api.ErrCodeTooManyHostnames},
	{ErrBadHostname, api.ErrCodeHostnameInvalid},
	{ErrHostNotAllowed, api.ErrCodeHostnameNotAllowed},
	{ErrNodeTokenRotated, api.ErrCodeNodeTokenRotated},
	{ErrHostAllowOff, api.ErrCodeHostAllowOff},
	{ErrServerHostname, api.ErrCodeServerHostnameInvalid},
	{ErrServerHostNotAllowed, api.ErrCodeServerHostnameNotAllowed},
	{ErrServerHostShared, api.ErrCodeServerHostnameShared},
	// Admin and user endpoints.
	{ErrServiceAccountToken, api.ErrCodeServiceAccountToken},
	{ErrNodeClientHostRule, api.ErrCodeNodeClientHostRule},
	{ErrEveryoneSensitive, api.ErrCodeEveryoneSensitive},
	// Workload access (workload.go).
	{ErrWorkloadNotActive, api.ErrCodeWorkloadNotActive},
	{ErrWorkloadIdentity, api.ErrCodeWorkloadIdentityMismatch},
	{ErrWorkloadClaim, api.ErrCodeWorkloadClaimRequired},
	{ErrWorkloadSubject, api.ErrCodeWorkloadSubjectForbidden},
	{ErrWorkloadClientReserved, api.ErrCodeWorkloadClientReserved},
	{ErrAccessNotApproved, api.ErrCodeWorkloadAccessNotApproved},
	{ErrAccessTooWeak, api.ErrCodeWorkloadAccessTooWeak},
	{ErrServerNotCovered, api.ErrCodeWorkloadServerNotCovered},
	{ErrWorkloadTooManyServers, api.ErrCodeTooManyPrincipals},
	{ErrNarrowWidens, api.ErrCodeApprovalNarrowingRefused},
	{ErrApprovalNote, api.ErrCodeApprovalNoteRequired},
}

// ErrorCode returns the api.ErrCode* of a policy refusal (err or any error it
// wraps, e.g. a *HostError). ok is false for errors that are not policy
// refusals; callers then fall back to a code derived from the HTTP status.
func ErrorCode(err error) (code string, ok bool) {
	for _, e := range errorCodes {
		if errors.Is(err, e.err) {
			return e.code, true
		}
	}
	return "", false
}
