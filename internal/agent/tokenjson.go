package agent

import (
	"encoding/json"

	"golang.org/x/oauth2"
)

// oauth2.Token drops the OIDC id_token when marshaled (it only lives in the
// unexported raw response). We need it at logout as id_token_hint, so every
// TokenStore serializes through these helpers, which carry it as one extra
// JSON field. Old stored tokens simply lack the field and load as before; old
// binaries ignore the extra field.
//
// The same trick records which issuer and client_id the token was obtained
// from (the "binding"): a token must never be presented to a different issuer
// (refresh, revocation, id_token_hint), see Login.checkBinding. A token without
// a binding was stored by an older version.

type storedToken struct {
	oauth2.Token
	IDToken  string `json:"id_token,omitempty"`
	Issuer   string `json:"issuer,omitempty"`
	ClientID string `json:"client_id,omitempty"`
}

const (
	extraIDToken  = "id_token"
	extraIssuer   = "sshtrust_issuer"
	extraClientID = "sshtrust_client_id"
)

func extraString(t *oauth2.Token, key string) string {
	if t == nil {
		return ""
	}
	s, _ := t.Extra(key).(string)
	return s
}

// idTokenOf returns the id_token attached to t (from a token response or a
// store), or "".
func idTokenOf(t *oauth2.Token) string { return extraString(t, extraIDToken) }

// bindingOf returns the issuer and client_id t was obtained from, "" when not
// recorded (token stored by an older version).
func bindingOf(t *oauth2.Token) (issuer, clientID string) {
	return extraString(t, extraIssuer), extraString(t, extraClientID)
}

// withMeta returns a copy of t carrying the given id_token and binding (t
// itself when all are empty).
func withMeta(t *oauth2.Token, idToken, issuer, clientID string) *oauth2.Token {
	m := map[string]any{}
	for k, v := range map[string]string{extraIDToken: idToken, extraIssuer: issuer, extraClientID: clientID} {
		if v != "" {
			m[k] = v
		}
	}
	if len(m) == 0 {
		return t
	}
	return t.WithExtra(m)
}

// withIDToken returns a copy of t carrying id (t itself when id is empty); the
// binding is kept.
func withIDToken(t *oauth2.Token, id string) *oauth2.Token {
	if id == "" {
		return t
	}
	iss, cid := bindingOf(t)
	return withMeta(t, id, iss, cid)
}

// withBinding returns a copy of t recorded as obtained from issuer/clientID;
// the id_token is kept.
func withBinding(t *oauth2.Token, issuer, clientID string) *oauth2.Token {
	return withMeta(t, idTokenOf(t), issuer, clientID)
}

func marshalToken(t *oauth2.Token) ([]byte, error) {
	iss, cid := bindingOf(t)
	return json.Marshal(storedToken{Token: *t, IDToken: idTokenOf(t), Issuer: iss, ClientID: cid})
}

func unmarshalToken(b []byte) (*oauth2.Token, error) {
	var s storedToken
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	t := s.Token
	return withMeta(&t, s.IDToken, s.Issuer, s.ClientID), nil
}
