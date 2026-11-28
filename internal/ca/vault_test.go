package ca

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/crypto/ssh"
)

// fakeVault serves <mount>/public_key for the given mounts; other paths 404.
func fakeVault(t *testing.T, keys map[string]ssh.PublicKey) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for mount, pk := range keys {
			if r.Method == http.MethodGet && r.URL.Path == "/v1/"+mount+"/public_key" {
				w.Write(ssh.MarshalAuthorizedKey(pk))
				return
			}
		}
		http.Error(w, `{"errors":["no CA"]}`, http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestVaultInitLoadsHostCA(t *testing.T) {
	userCA, hostCA := newSigner(t).PublicKey(), newSigner(t).PublicKey()
	vs := fakeVault(t, map[string]ssh.PublicKey{"ssh-user": userCA, "ssh-host": hostCA})
	v := &VaultIssuer{Addr: vs.URL, UserMount: "ssh-user", HostMount: "ssh-host"}
	if err := v.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(v.UserCAPublicKey().Marshal(), userCA.Marshal()) {
		t.Fatal("wrong user CA")
	}
	if hk := v.HostCAPublicKey(); hk == nil || !bytes.Equal(hk.Marshal(), hostCA.Marshal()) {
		t.Fatal("wrong host CA")
	}
}

func TestVaultInitWithoutHostMount(t *testing.T) {
	vs := fakeVault(t, map[string]ssh.PublicKey{"ssh-user": newSigner(t).PublicKey()})
	v := &VaultIssuer{Addr: vs.URL, UserMount: "ssh-user"}
	if err := v.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	if v.HostCAPublicKey() != nil {
		t.Fatal("no host mount must give a nil host CA")
	}
}

func TestVaultInitFailsOnUnreadableHostCA(t *testing.T) {
	vs := fakeVault(t, map[string]ssh.PublicKey{"ssh-user": newSigner(t).PublicKey()})
	v := &VaultIssuer{Addr: vs.URL, UserMount: "ssh-user", HostMount: "ssh-host"}
	if err := v.Init(context.Background()); err == nil {
		t.Fatal("configured host mount without a readable CA must fail Init")
	}
	if v.HostCAPublicKey() != nil {
		t.Fatal("host CA set despite error")
	}
}

func TestVaultInitFailsOnUnreadableUserCA(t *testing.T) {
	vs := fakeVault(t, map[string]ssh.PublicKey{"ssh-host": newSigner(t).PublicKey()})
	v := &VaultIssuer{Addr: vs.URL, UserMount: "ssh-user", HostMount: "ssh-host"}
	if err := v.Init(context.Background()); err == nil {
		t.Fatal("unreadable user CA must fail Init")
	}
}
