package agent

// peerOwnerAllowed is the pure acceptance rule for the owner of a unix-socket
// peer: the same uid as ours, or root. It has no OS dependency (the peer uid
// itself comes from peerUID, which exists on darwin and linux only), so the
// rule is tested on every platform. An unverifiable peer (ok false) is refused
// by the caller (fail closed).
func peerOwnerAllowed(uid, self uint32) bool {
	return uid == self || uid == 0
}
