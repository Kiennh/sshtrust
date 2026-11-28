package main

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
)

func TestStatusJSONLoggedIn(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	if code := e.exec("status", "--json"); code != 0 {
		t.Fatalf("code %d: %s", code, e.errw)
	}
	var st statusJSON
	if err := json.Unmarshal(e.out.Bytes(), &st); err != nil {
		t.Fatalf("%v: %s", err, e.out)
	}
	if !st.LoggedIn || st.DeviceID == "" || st.KeyProtection != "software" || len(st.Devices) != 1 || st.Devices[0].Status != "active" {
		t.Errorf("%+v", st)
	}
}

func TestStatusJSONLoggedOutNeverFails(t *testing.T) {
	e := newTestEnv(t)
	e.a.token = func(context.Context) (string, error) { return "", agent.ErrLoginRequired }
	if code := e.exec("status", "--json"); code != 0 {
		t.Fatalf("code %d: %s", code, e.errw)
	}
	var st statusJSON
	if err := json.Unmarshal(e.out.Bytes(), &st); err != nil {
		t.Fatalf("%v: %s", err, e.out)
	}
	if st.LoggedIn || st.Devices == nil || len(st.Devices) != 0 {
		t.Errorf("%+v", st)
	}
}

func TestEnrollJSON(t *testing.T) {
	e := newTestEnv(t)
	if code := e.exec("enroll", "--name", "laptop", "--json"); code != 0 {
		t.Fatalf("code %d: %s", code, e.errw)
	}
	var d api.DeviceResponse
	if err := json.Unmarshal(e.out.Bytes(), &d); err != nil {
		t.Fatalf("%v: %s", err, e.out)
	}
	if d.ID == "" || d.Name != "laptop" || d.Status != "pending" {
		t.Errorf("%+v", d)
	}
}

func TestLogJSON(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	if code := e.exec("log", "--json"); code != 0 {
		t.Fatalf("code %d: %s", code, e.errw)
	}
	var page api.AuditPage
	if err := json.Unmarshal(e.out.Bytes(), &page); err != nil || page.Events == nil {
		t.Fatalf("%v: %s", err, e.out)
	}
}
