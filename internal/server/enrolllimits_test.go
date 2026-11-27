package server

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// enrollWith enrolls a fresh P-256 device, letting mod change the request.
func (f *accessFixture) enrollWith(t *testing.T, token string, mod func(*api.EnrollRequest)) (ssh.Signer, *httptest.ResponseRecorder) {
	t.Helper()
	device := signer(t)
	ts := f.now.Unix()
	proof, _ := api.Prove(device, api.EnrollMessage(ts, device.PublicKey()))
	req := api.EnrollRequest{
		Name: "laptop", Platform: "linux", OSVersion: "Ubuntu 24.04", DevicePublicKey: string(ssh.MarshalAuthorizedKey(device.PublicKey())),
		KeyProtection: "software", Timestamp: ts, Proof: proof,
	}
	if mod != nil {
		mod(&req)
	}
	return device, do(t, f.h, "POST", "/v1/devices", token, req)
}

func (f *accessFixture) deviceCount(t *testing.T) int {
	t.Helper()
	ds, err := f.store.ListDevices(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	return len(ds)
}

// Security review M3(a): name ≤ 64, os_version ≤ 64, serial ≤ 128 bytes,
// single line, no control or invisible format (bidi, zero-width) characters.
func TestEnrollTextLimits(t *testing.T) {
	f := newAccessFixture(t)
	f.srv.lim.enroll = newWindowLimiter(-1, 0) // this test is about content only
	ok := []func(*api.EnrollRequest){
		func(r *api.EnrollRequest) { r.Name = strings.Repeat("a", 64) },
		func(r *api.EnrollRequest) { r.Name = "Máy của Kiên — MacBook" },
		func(r *api.EnrollRequest) { r.OSVersion = strings.Repeat("9", 64) },
		func(r *api.EnrollRequest) { r.Serial = strings.Repeat("S", 128) },
		func(r *api.EnrollRequest) { r.Name, r.OSVersion, r.Serial = "", "", "" },
	}
	for i, mod := range ok {
		if _, rec := f.enrollWith(t, "kien", mod); rec.Code != http.StatusCreated {
			t.Errorf("ok[%d]: %d %s", i, rec.Code, rec.Body)
		}
		// Keep under the pending cap.
		ds, _ := f.store.ListDevices(t.Context(), "u1")
		for _, d := range ds {
			_ = f.store.SetDeviceStatus(t.Context(), d.ID, registry.StatusActive)
		}
	}
	before := f.deviceCount(t)
	bad := map[string]func(*api.EnrollRequest){
		"name 65":        func(r *api.EnrollRequest) { r.Name = strings.Repeat("a", 65) },
		"name 65 multi":  func(r *api.EnrollRequest) { r.Name = strings.Repeat("ê", 33) }, // 66 bytes
		"os_version 65":  func(r *api.EnrollRequest) { r.OSVersion = strings.Repeat("9", 65) },
		"serial 129":     func(r *api.EnrollRequest) { r.Serial = strings.Repeat("S", 129) },
		"name newline":   func(r *api.EnrollRequest) { r.Name = "laptop\nadmin approved" },
		"name tab":       func(r *api.EnrollRequest) { r.Name = "lap\ttop" },
		"name NUL":       func(r *api.EnrollRequest) { r.Name = "lap\x00top" },
		"name ESC":       func(r *api.EnrollRequest) { r.Name = "\x1b[31mred" },
		"name C1":        func(r *api.EnrollRequest) { r.Name = "lap\u0085top" },
		"name RLO":       func(r *api.EnrollRequest) { r.Name = "laptop\u202egpj.exe" },
		"name RLI":       func(r *api.EnrollRequest) { r.Name = "\u2067laptop\u2069" },
		"name LRM":       func(r *api.EnrollRequest) { r.Name = "lap\u200etop" },
		"name ZWSP":      func(r *api.EnrollRequest) { r.Name = "lap\u200btop" },
		"name BOM":       func(r *api.EnrollRequest) { r.Name = "\ufefflaptop" },
		"name LS":        func(r *api.EnrollRequest) { r.Name = "lap\u2028top" },
		"os_version RLO": func(r *api.EnrollRequest) { r.OSVersion = "14.\u202e1" },
		"serial newline": func(r *api.EnrollRequest) { r.Serial = "ABC\n123" },
	}
	for name, mod := range bad {
		_, rec := f.enrollWith(t, "kien", mod)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if n := f.deviceCount(t); n != before {
		t.Fatalf("rejected enrollments stored: %d -> %d", before, n)
	}
}

// Security review M1/M3: the device key must be a plain P-256 key too.
func TestEnrollRejectsNonP256DeviceKey(t *testing.T) {
	f := newAccessFixture(t)
	f.srv.lim.enroll = newWindowLimiter(-1, 0)
	for name, k := range nonP256Keys(t) {
		_, rec := f.enrollWith(t, "kien", func(r *api.EnrollRequest) {
			r.DevicePublicKey = k.line
			if k.key != nil {
				r.Proof = "AAAA" // no private key at hand; refused before the proof anyway
			}
		})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "device_public_key") {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if n := f.deviceCount(t); n != 0 {
		t.Fatalf("%d devices stored", n)
	}
}

// Security review M3(b): POST /v1/devices is rate limited per sub, before
// the body is read.
func TestEnrollRateLimitedPerSub(t *testing.T) {
	f := newAccessFixture(t)
	l := Limits{EnrollPerHour: 2}
	l.applyDefaults()
	f.srv.lim = newLimiters(l)
	for i := range 2 {
		if _, rec := f.enrollWith(t, "kien", nil); rec.Code != http.StatusCreated {
			t.Fatalf("enroll %d: %d %s", i, rec.Code, rec.Body)
		}
	}
	// Over budget: 429 even for a body that would be a 400.
	rec := do(t, f.h, "POST", "/v1/devices", "kien", "not an object")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "3600" {
		t.Fatalf("over limit: %d retry-after=%q %s", rec.Code, rec.Header().Get("Retry-After"), rec.Body)
	}
	if _, rec := f.enrollWith(t, "kien", nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over limit valid body: %d", rec.Code)
	}
	// Another user has its own budget.
	if _, rec := f.enrollWith(t, "lan", nil); rec.Code != http.StatusCreated {
		t.Fatalf("lan: %d %s", rec.Code, rec.Body)
	}
	// Unauthenticated requests never reach the limiter (401).
	if rec := do(t, f.h, "POST", "/v1/devices", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", rec.Code)
	}
}

// Security review M3(c): at most maxPendingDevicesPerOwner pending devices
// per owner_sub; further enrollments answer 409 until one is approved or
// revoked. Active/revoked devices and other users do not count.
func TestEnrollPendingCapPerOwner(t *testing.T) {
	f := newAccessFixture(t)
	var ids []string
	for i := range maxPendingDevicesPerOwner {
		_, rec := f.enrollWith(t, "kien", nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("enroll %d: %d %s", i, rec.Code, rec.Body)
		}
		ids = append(ids, decode[api.DeviceResponse](t, rec).ID)
	}
	_, rec := f.enrollWith(t, "kien", nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), strconv.Itoa(maxPendingDevicesPerOwner)+" thiết bị đang chờ duyệt") {
		t.Fatalf("over cap: %d %s", rec.Code, rec.Body)
	}
	if n := f.deviceCount(t); n != maxPendingDevicesPerOwner {
		t.Fatalf("devices stored: %d", n)
	}
	// Another user is unaffected.
	if _, rec := f.enrollWith(t, "lan", nil); rec.Code != http.StatusCreated {
		t.Fatalf("lan: %d %s", rec.Code, rec.Body)
	}
	// Approving one frees a slot.
	f.mustDo(t, http.StatusNoContent, "POST", "/v1/admin/devices/"+ids[0]+"/approve", "admin", nil)
	if _, rec := f.enrollWith(t, "kien", nil); rec.Code != http.StatusCreated {
		t.Fatalf("after approve: %d %s", rec.Code, rec.Body)
	}
	if _, rec := f.enrollWith(t, "kien", nil); rec.Code != http.StatusConflict {
		t.Fatalf("cap again: %d %s", rec.Code, rec.Body)
	}
	// The owner revoking a pending device frees a slot too.
	if rec := do(t, f.h, "POST", "/v1/devices/"+ids[1]+"/revoke", "kien", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke: %d", rec.Code)
	}
	if _, rec := f.enrollWith(t, "kien", nil); rec.Code != http.StatusCreated {
		t.Fatalf("after revoke: %d %s", rec.Code, rec.Body)
	}
}

// With auto_approve (dev) devices are active at once: no pending cap.
func TestEnrollPendingCapIgnoresAutoApprove(t *testing.T) {
	f := newAccessFixture(t)
	f.srv.AutoApprove = true
	for i := range maxPendingDevicesPerOwner + 2 {
		if _, rec := f.enrollWith(t, "kien", nil); rec.Code != http.StatusCreated {
			t.Fatalf("enroll %d: %d %s", i, rec.Code, rec.Body)
		}
	}
}

// Security review M3(d): GET /v1/admin/devices and /v1/admin/users return at
// most limit rows (default and maximum maxAdminList) and flag a cut list
// with X-SSHTrust-Truncated: true. Filters apply before the limit.
func TestAdminListsLimit(t *testing.T) {
	f := newAccessFixture(t)
	f.enrollActive(t, "kien", registry.KeySoftware)
	f.enrollActive(t, "kien", registry.KeySoftware)
	f.enrollActive(t, "lan", registry.KeySoftware)
	_, rec := f.enrollWith(t, "lan", nil) // pending
	pendingID := decode[api.DeviceResponse](t, rec).ID

	rec = f.mustDo(t, http.StatusOK, "GET", "/v1/admin/devices", "admin", nil)
	if n := len(decode[[]api.DeviceResponse](t, rec)); n != 4 || rec.Header().Get("X-SSHTrust-Truncated") != "" {
		t.Fatalf("default: %d truncated=%q", n, rec.Header().Get("X-SSHTrust-Truncated"))
	}
	rec = f.mustDo(t, http.StatusOK, "GET", "/v1/admin/devices?limit=2", "admin", nil)
	if n := len(decode[[]api.DeviceResponse](t, rec)); n != 2 || rec.Header().Get("X-SSHTrust-Truncated") != "true" {
		t.Fatalf("limit=2: %d truncated=%q", n, rec.Header().Get("X-SSHTrust-Truncated"))
	}
	rec = f.mustDo(t, http.StatusOK, "GET", "/v1/admin/devices?limit=4", "admin", nil)
	if rec.Header().Get("X-SSHTrust-Truncated") != "" {
		t.Fatal("limit == count must not be truncated")
	}
	rec = f.mustDo(t, http.StatusOK, "GET", "/v1/admin/devices?status=pending&limit=1", "admin", nil)
	if ds := decode[[]api.DeviceResponse](t, rec); len(ds) != 1 || ds[0].ID != pendingID || ds[0].OwnerUsername != "lan" ||
		rec.Header().Get("X-SSHTrust-Truncated") != "" {
		t.Fatalf("status filter: %+v", ds)
	}
	rec = f.mustDo(t, http.StatusOK, "GET", "/v1/admin/devices?owner=kien", "admin", nil)
	if ds := decode[[]api.DeviceResponse](t, rec); len(ds) != 2 || ds[0].OwnerSub != "u1" {
		t.Fatalf("owner filter: %+v", ds)
	}
	rec = f.mustDo(t, http.StatusOK, "GET", "/v1/admin/devices?owner=u2", "admin", nil)
	if ds := decode[[]api.DeviceResponse](t, rec); len(ds) != 2 {
		t.Fatalf("owner sub filter: %+v", ds)
	}

	rec = f.mustDo(t, http.StatusOK, "GET", "/v1/admin/users", "admin", nil)
	us := decode[[]api.UserSummary](t, rec)
	if len(us) != 2 || us[0].Username != "kien" || us[0].Devices != 2 || us[0].ActiveDevices != 2 ||
		us[1].Username != "lan" || us[1].Devices != 2 || us[1].ActiveDevices != 1 || rec.Header().Get("X-SSHTrust-Truncated") != "" {
		t.Fatalf("users: %+v", us)
	}
	rec = f.mustDo(t, http.StatusOK, "GET", "/v1/admin/users?limit=1", "admin", nil)
	if us := decode[[]api.UserSummary](t, rec); len(us) != 1 || us[0].Username != "kien" || rec.Header().Get("X-SSHTrust-Truncated") != "true" {
		t.Fatalf("users limit=1: %+v", us)
	}

	for _, path := range []string{"/v1/admin/devices", "/v1/admin/users"} {
		for _, v := range []string{"0", "-1", "1001", "abc", "1e3", ""} {
			q := path + "?limit=" + v
			want := http.StatusBadRequest
			if v == "" {
				want = http.StatusOK
			}
			if rec := do(t, f.h, "GET", q, "admin", nil); rec.Code != want {
				t.Errorf("%s: %d %s", q, rec.Code, rec.Body)
			}
		}
		if rec := do(t, f.h, "GET", path+"?limit="+strconv.Itoa(maxAdminList), "admin", nil); rec.Code != http.StatusOK {
			t.Errorf("%s max limit: %d", path, rec.Code)
		}
	}
}
