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

type storedToken struct {
	oauth2.Token
	IDToken string `json:"id_token,omitempty"`
}

// idTokenOf returns the id_token attached to t (from a token response or a
// store), or "".
func idTokenOf(t *oauth2.Token) string {
	if t == nil {
		return ""
	}
	s, _ := t.Extra("id_token").(string)
	return s
}

// withIDToken returns a copy of t carrying id (t itself when id is empty).
func withIDToken(t *oauth2.Token, id string) *oauth2.Token {
	if id == "" {
		return t
	}
	return t.WithExtra(map[string]any{"id_token": id})
}

func marshalToken(t *oauth2.Token) ([]byte, error) {
	return json.Marshal(storedToken{Token: *t, IDToken: idTokenOf(t)})
}

func unmarshalToken(b []byte) (*oauth2.Token, error) {
	var s storedToken
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	t := s.Token
	return withIDToken(&t, s.IDToken), nil
}
