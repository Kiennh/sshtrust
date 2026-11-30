package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// addAddressedServer creates web1 (hostname web1.internal, connect address
// 10.1.2.3, port 2200) with a grant for kien on account ubuntu.
func addAddressedServer(e *testEnv) {
	e.t.Helper()
	now := time.Now()
	sv := &registry.Server{ID: registry.NewID(), Name: "web1", Hostname: "web1.internal", Address: "10.1.2.3",
		Port: 2200, Env: registry.Env("dev"), Description: "mô tả web1", Accounts: []string{"ubuntu"}, CreatedAt: now, UpdatedAt: now}
	if err := e.store.CreateServer(context.Background(), sv); err != nil {
		e.t.Fatal(err)
	}
	e.addGrant(sv.ID, "ubuntu", "kien", nil)
}

func TestSSHPrintConnectsToAddress(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	addAddressedServer(e)

	if code := e.exec("ssh", "ubuntu@web1", "--print"); code != 0 {
		t.Fatalf("exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	line := strings.TrimSpace(e.out.String())
	for _, want := range []string{"-p 2200", "-o HostKeyAlias=web1.internal", "-- 10.1.2.3"} {
		if !strings.Contains(line, want) {
			t.Errorf("--print lacks %q: %s", want, line)
		}
	}
	if strings.Contains(line, "-- web1.internal") {
		t.Errorf("ssh must not be given the hostname as destination: %s", line)
	}
	msg := e.errw.String()
	if !strings.Contains(msg, "Kết nối ubuntu@web1") || !strings.Contains(msg, "(10.1.2.3:2200, host web1.internal)") {
		t.Errorf("connect message must show the real target: %s", msg)
	}
}

func TestSSHPrintWithoutAddressUnchanged(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()

	if code := e.exec("ssh", "ubuntu@sshd-1", "--print"); code != 0 {
		t.Fatalf("exit %d\nerr: %s", code, e.errw)
	}
	line := e.out.String()
	if strings.Contains(line, "HostKeyAlias") || !strings.Contains(line, "-- 10.0.0.5") {
		t.Errorf("no address: hostname is the destination: %s", line)
	}
	if !strings.Contains(e.errw.String(), "(10.0.0.5:2222)") {
		t.Errorf("message: %s", e.errw)
	}
}

func TestServersShowsAddressAndSearchesIt(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	addAddressedServer(e)

	if code := e.exec("servers"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	if out := e.out.String(); !strings.Contains(out, "10.1.2.3:2200, host web1.internal") || !strings.Contains(out, "10.0.0.5:2222") {
		t.Fatalf("table lacks address:\n%s", out)
	}
	e.reset()
	e.exec("servers", "10.1.2")
	if out := e.out.String(); !strings.Contains(out, "web1") || strings.Contains(out, "sshd-1") {
		t.Fatalf("search by address:\n%s", out)
	}
	e.reset()
	if code := e.exec("servers", "--json", "web1"); code != 0 {
		t.Fatal(e.errw)
	}
	var got []struct {
		Address  string `json:"address"`
		Hostname string `json:"hostname"`
	}
	if err := json.Unmarshal(e.out.Bytes(), &got); err != nil || len(got) != 1 || got[0].Address != "10.1.2.3" || got[0].Hostname != "web1.internal" {
		t.Fatalf("json: %v %s", err, e.out)
	}
}

func TestServerItemsDetailAndSearch(t *testing.T) {
	s := api.MyServer{Name: "web1", Hostname: "web1.internal", Address: "10.1.2.3", Port: 2200, Env: "dev",
		Accounts: []api.MyAccount{{Account: "ubuntu", Principal: "web1:ubuntu", Via: "user"}}}
	items := serverItems([]api.MyServer{s}, time.Now())
	if len(items) != 1 || items[0].Detail != "10.1.2.3:2200, host web1.internal" || !strings.Contains(items[0].Search, "10.1.2.3") {
		t.Fatalf("picker item: %+v", items)
	}
}
