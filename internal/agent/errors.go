package agent

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// ErrLoginRequired means the user must run `sshtrust login` (no token, session
// expired, or the CA rejected the token with 401).
var ErrLoginRequired = errors.New("cần đăng nhập")

// loginRequiredError keeps the user-facing message while matching
// errors.Is(err, ErrLoginRequired).
type loginRequiredError struct {
	msg string
	err error
}

func (e *loginRequiredError) Error() string { return e.msg }
func (e *loginRequiredError) Unwrap() error { return e.err }
func (e *loginRequiredError) Is(t error) bool {
	return t == ErrLoginRequired
}

// HTTPError is a non-2xx answer from the CA.
type HTTPError struct {
	Method, Path string
	Status       int
	StatusText   string // "403 Forbidden"
	Message      string // CA's {"error": ...}
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("%s %s: %s (%s)", e.Method, e.Path, e.StatusText, e.Message)
}

// Is makes a 401 from the CA count as "login required".
func (e *HTTPError) Is(t error) bool {
	return t == ErrLoginRequired && e.Status == http.StatusUnauthorized
}

// NetworkError means the CA could not be reached at all.
type NetworkError struct {
	URL string
	Err error
}

// Error cleans the text it carries. The cause comes from the network stack and
// can contain names from the peer's certificate (a x509 hostname mismatch lists
// the certificate's DNS names, which may hold ESC; R6-01), so every caller that
// prints it is covered, not only those that remember to call Clean.
func (e *NetworkError) Error() string {
	return "không kết nối được CA " + Clean(e.URL) + ": " + Clean(e.Err.Error())
}
func (e *NetworkError) Unwrap() error { return e.Err }

// Explain turns an error into a Vietnamese message with a suggested next step.
// Errors it does not recognise are returned unchanged. The CA's own message is
// always kept in parentheses so nothing is hidden from the user.
//
// The whole text is cleaned (CleanLines), whatever its source: an error from
// Keycloak or from the network may carry server text (R5-03).
func Explain(err error) string {
	return CleanLines(explain(err))
}

func explain(err error) string {
	if err == nil {
		return ""
	}
	var he *HTTPError
	if !errors.As(err, &he) {
		var ne *NetworkError
		if errors.As(err, &ne) {
			return ne.Error() + "\n  gợi ý: kiểm tra mạng/VPN và `ca_url` trong ~/.sshtrust/config.json"
		}
		return err.Error()
	}
	detail := ""
	if he.Message != "" {
		detail = " (CA: " + Clean(he.Message) + ")"
	}
	switch he.Status {
	case http.StatusUnauthorized:
		return "CA không chấp nhận phiên đăng nhập (hết hạn hoặc không hợp lệ)" + detail + "\n  bước tiếp: chạy `sshtrust login` rồi thử lại"
	case http.StatusForbidden:
		return explainForbidden(he, detail)
	case http.StatusConflict:
		if strings.HasPrefix(he.Path, "/v1/ssh/sign") {
			return "quyền truy cập vừa thay đổi trong lúc cấp chứng chỉ" + detail + "\n  bước tiếp: thử lại; nếu vẫn lỗi, xem `sshtrust servers` để biết quyền hiện có"
		}
		return "xung đột dữ liệu" + detail
	case http.StatusNotFound:
		return "không tìm thấy" + detail
	case http.StatusBadRequest:
		return "yêu cầu không hợp lệ" + detail
	}
	if he.Status >= 500 {
		return "CA đang gặp lỗi (" + he.StatusText + ")" + detail + "\n  bước tiếp: thử lại sau, báo quản trị viên nếu lỗi kéo dài"
	}
	return he.Error()
}

func explainForbidden(he *HTTPError, detail string) string {
	m := strings.ToLower(he.Message)
	switch {
	case strings.Contains(m, "device is not active"):
		return "thiết bị chưa được duyệt hoặc đã bị thu hồi" + detail + "\n  bước tiếp: chờ quản trị viên duyệt (xem `sshtrust status`), hoặc `sshtrust enroll` nếu đã bị thu hồi"
	case strings.Contains(m, "unknown device"):
		return "CA không biết thiết bị này" + detail + "\n  bước tiếp: chạy `sshtrust enroll`"
	case strings.Contains(m, "step-up"):
		return "server này cần xác thực nhiều lớp (MFA)" + detail + "\n  bước tiếp: chạy `sshtrust login` và hoàn tất bước MFA, rồi thử lại"
	case strings.Contains(m, "attestation"):
		return "CA yêu cầu thiết bị có chứng thực phần cứng" + detail
	case strings.Contains(m, "another user"):
		return "thiết bị thuộc người dùng khác" + detail
	case strings.Contains(m, "no ssh principals"), strings.Contains(m, "no principals"):
		return "không có quyền phù hợp để cấp chứng chỉ" + detail + "\n  nguyên nhân thường gặp: chưa được cấp quyền (grant) hoặc hết hạn; server prod không cấp cho thiết bị khóa phần mềm hoặc khóa phần cứng chưa được quản trị viên xác nhận\n  bước tiếp: xem `sshtrust servers`, hoặc nhờ quản trị viên cấp quyền"
	case strings.Contains(m, "proof"):
		return "CA từ chối bằng chứng sở hữu khóa của thiết bị" + detail + "\n  gợi ý: kiểm tra đồng hồ máy (lệch tối đa ±2 phút)"
	}
	return "CA từ chối yêu cầu" + detail + "\n  bước tiếp: xem `sshtrust servers` để biết quyền của bạn, hoặc liên hệ quản trị viên"
}

// ErrLoginRequiredForTest builds a login-required error; tests in other
// packages use it to simulate an expired session.
func ErrLoginRequiredForTest() error {
	return &loginRequiredError{msg: "phiên hết hạn, chạy lại `sshtrust login`", err: ErrLoginRequired}
}

// IsNotFound reports whether err is a 404 answer from the CA.
func IsNotFound(err error) bool {
	var he *HTTPError
	return errors.As(err, &he) && he.Status == http.StatusNotFound
}
