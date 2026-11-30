package main

import "github.com/evgcorp/sshtrust/internal/agent"

// commandTree is the single source of truth for argument parsing, --help and
// shell completion. Handlers are looked up by command path in app.dispatch.
func commandTree() *agent.CmdSpec {
	root := &agent.CmdSpec{Subs: []agent.CmdSpec{
		{Name: "ssh", Desc: "Kết nối SSH tới server theo tên (tự xin chứng chỉ nếu cần)",
			Usage: "[account@]server [--print] [-- tham số ssh]",
			Long: `Tìm server theo tên (khớp chính xác, rồi tiền tố, rồi chứa), chọn account,
đảm bảo có chứng chỉ còn hạn cho đúng principal <server>:<account> rồi chạy ssh thật.
Không có đối số và đang ở terminal: mở bộ chọn tương tác (như "sshtrust connect").

Tham số sau "--" được chuyển nguyên cho ssh: các tùy chọn (-L, -v, ...) đặt trước
đích, phần còn lại là lệnh chạy trên server. Ví dụ:
  sshtrust ssh sshd-1
  sshtrust ssh root@sshd-1 -- -L 8080:localhost:80
  sshtrust ssh sshd-1 -- uptime`,
			Args: []agent.ArgKind{agent.ArgTarget},
			Flags: []agent.FlagSpec{
				{Name: "print", Desc: "chỉ in lệnh ssh sẽ chạy, không chạy"},
				{Name: "refresh", Desc: "làm mới danh sách server từ CA trước khi tìm"},
			}},
		{Name: "connect", Desc: "Chọn server (và account) từ danh sách tương tác rồi SSH",
			Long: "Mũi tên lên/xuống chọn, gõ để lọc theo tên/mô tả/môi trường, Enter xác nhận, Esc hoặc Ctrl-C thoát.",
			Flags: []agent.FlagSpec{
				{Name: "print", Desc: "chỉ in lệnh ssh sẽ chạy, không chạy"},
				{Name: "refresh", Desc: "làm mới danh sách server từ CA"},
			}},
		{Name: "servers", Desc: "Liệt kê server bạn được vào",
			Usage: "[lọc] [--json] [--refresh]",
			Long:  "Dùng cache cục bộ (~/.sshtrust/profiles/<CA>/servers.json, mỗi CA một cache); cache quá 10 phút hoặc --refresh thì hỏi lại CA.\nCó nhiều CA thì liệt kê server của mọi CA, có cột CA (--ca <tên> chỉ một CA).",
			Args:  []agent.ArgKind{agent.ArgServer},
			Flags: []agent.FlagSpec{
				{Name: "json", Desc: "xuất JSON"},
				{Name: "refresh", Desc: "bỏ qua cache, hỏi lại CA"},
			}},
		{Name: "cert", Desc: "Xin chứng chỉ SSH và nạp vào ssh-agent",
			Usage: "[-s server[:account]]... [-p principal]...",
			Long:  "Không có -s/-p: xin mọi principal bạn được phép. -s server chọn mọi account của server, -s server:account chọn một account.",
			Flags: []agent.FlagSpec{
				{Name: "server", Short: "s", Desc: "server[:account] cần xin (thay cho nhớ principal)", Takes: true, Meta: "SERVER[:ACCOUNT]", Value: agent.ArgServerAccount, Multi: true},
				{Name: "principal", Short: "p", Desc: "principal cần xin, ví dụ sshd-1:ubuntu", Takes: true, Meta: "PRINCIPAL", Multi: true},
			}},
		{Name: "sync-config", Desc: "Sinh ~/.sshtrust/ssh_config để dùng `ssh <server>` thuần OpenSSH",
			Long: `Tạo một khối "Host <server>.sshtrust" cho mỗi server bạn được vào (alias có hậu tố .sshtrust, để
tên do CA đặt, ví dụ github.com, không bao giờ trở thành Host thật; "sshtrust ssh" nhận cả tên gốc lẫn alias). Thêm dòng sau vào đầu ~/.ssh/config
(hoặc chạy với --install để lệnh này làm giúp, có hỏi xác nhận và sao lưu):
  Include ~/.sshtrust/ssh_config
Lệnh --install từ chối nếu ~/.ssh/config đã có khối Host trùng alias. Sau đó: ssh <server>.sshtrust
Chứng chỉ hết hạn thì chạy "sshtrust cert -s <server>"; "sshtrust ssh <server>" tự làm việc đó.`,
			Flags: []agent.FlagSpec{
				{Name: "install", Desc: "thêm dòng Include vào ~/.ssh/config (hỏi xác nhận, có sao lưu)"},
				{Name: "yes", Short: "y", Desc: "không hỏi xác nhận"},
				{Name: "refresh", Desc: "làm mới danh sách server từ CA"},
			}},
		{Name: "log", Desc: "Nhật ký của chính bạn (xin chứng chỉ, đăng nhập SSH, thiết bị)",
			Flags: []agent.FlagSpec{
				{Name: "limit", Desc: "số dòng tối đa (mặc định 20, tối đa 500)", Takes: true, Meta: "N"},
				{Name: "since", Desc: "chỉ lấy trong khoảng này, ví dụ 24h, 7d", Takes: true, Meta: "THỜI_LƯỢNG"},
				{Name: "json", Desc: "xuất JSON (cho app/script)"},
			}},
		{Name: "status", Desc: "Xem thiết bị, chứng chỉ hiện tại và số server truy cập được",
			Flags: []agent.FlagSpec{{Name: "json", Desc: "xuất JSON (không bao giờ hỏi đăng nhập; chưa đăng nhập thì logged_in=false)"}}},
		{Name: "login", Desc: "Đăng nhập Keycloak",
			Flags: []agent.FlagSpec{{Name: "device", Desc: "dùng Device Authorization Grant (máy không có trình duyệt)"}}},
		{Name: "enroll", Desc: "Đăng ký thiết bị này với CA",
			Long: `Loại khóa được chọn một lần lúc đăng ký rồi giữ nguyên (khóa thiết bị là định danh ở CA):
  macOS: khóa trong Secure Enclave nếu có binary "sshtrust-se" cạnh sshtrust và máy hỗ trợ
         (Touch ID hoặc mật khẩu đăng nhập); nếu không, dùng khóa phần mềm và báo rõ lý do.
  Linux, Windows: khóa phần mềm.
Với Secure Enclave, khóa thiết bị cũng là khóa của chứng chỉ SSH (một khóa duy nhất). CA chỉ công
nhận khóa phần cứng và cấp server prod sau khi quản trị viên xác nhận thủ công thiết bị trên admin
portal (hoặc khi có attestation thật); trước đó thiết bị bị xử lý như khóa phần mềm.
Đặt SSHTRUST_KEY_PROTECTION=software để luôn dùng khóa phần mềm. Muốn đổi loại khóa: chạy
"sshtrust unenroll" (tự thu hồi thiết bị cũ ở CA và xóa khóa), rồi "sshtrust enroll" lại.
Thiết bị đăng ký lại là thiết bị mới (khóa mới) nên cần quản trị viên duyệt lại.`,
			Flags: []agent.FlagSpec{
				{Name: "name", Desc: "tên thiết bị (mặc định: hostname)", Takes: true, Meta: "TÊN"},
				{Name: "json", Desc: "xuất thiết bị vừa đăng ký dạng JSON (cho app/script)"},
			}},
		{Name: "unenroll", Desc: "Hủy đăng ký thiết bị này: thu hồi ở CA rồi xóa khóa/chứng chỉ trên máy",
			Long: `Ngược với "sshtrust enroll". Thu hồi thiết bị ở CA TRƯỚC (chứng chỉ còn hạn của thiết bị bị
thu hồi), rồi xóa khóa (kể cả trong Secure Enclave), chứng chỉ và device_id trên máy này. Nếu CA lỗi
(mạng, hết phiên đăng nhập) thì khóa cục bộ được giữ nguyên để thử lại. Thiết bị đã không còn trên
CA (404) được coi là đã thu hồi. Cần đăng nhập ("sshtrust login") trừ khi dùng --local.
Sau đó chạy "sshtrust enroll" để đăng ký lại (thiết bị mới cần quản trị viên duyệt).`,
			Flags: []agent.FlagSpec{
				{Name: "yes", Short: "y", Desc: "không hỏi xác nhận (bắt buộc khi không có terminal)"},
				{Name: "local", Desc: "chỉ xóa cục bộ, không liên hệ CA (thiết bị vẫn còn trên CA cho tới khi bị thu hồi)"},
			}},
		{Name: "logout", Desc: "Đăng xuất Keycloak (thu hồi token, kết thúc phiên SSO) và xóa token/cache cục bộ",
			Long: "Mở trình duyệt để kết thúc phiên SSO trên Keycloak, nên lần `sshtrust login` sau sẽ hỏi lại mật khẩu.\nLỗi mạng/Keycloak chỉ cảnh báo, token cục bộ luôn bị xóa.",
			Flags: []agent.FlagSpec{
				{Name: "local", Desc: "chỉ xóa token/cache cục bộ, không liên hệ Keycloak (máy không có trình duyệt)"},
				{Name: "forget-device", Desc: "quên luôn thiết bị: xóa khóa (kể cả trong Secure Enclave), chứng chỉ và device_id trên máy này"},
			}},
		{Name: "completion", Desc: "In script tự động hoàn thành cho bash|zsh|fish|powershell",
			Usage: "bash|zsh|fish|powershell", Long: agent.CompletionInstallHelp,
			Args: []agent.ArgKind{agent.ArgShell}},
		{Name: "version", Desc: "In phiên bản"},
		{Name: "__complete", Hidden: true, Variadic: true, Args: []agent.ArgKind{agent.ArgFree}},
		{Name: "__refresh", Hidden: true},
		caGroup,
	}}
	for i := range root.Subs {
		if caScoped[root.Subs[i].Name] {
			root.Subs[i].Flags = append(root.Subs[i].Flags, caFlag)
		}
	}
	return root
}

// caFlag selects the CA a command acts on (profiles.go, cmd_ca.go).
var caFlag = agent.FlagSpec{Name: "ca", Desc: "CA mà lệnh dùng (tên profile hoặc địa chỉ https); không có thì dùng CA mặc định hoặc CA duy nhất", Takes: true, Meta: "TÊN|URL"}

// caScoped are the commands that take --ca: the ones that act on one CA, and the
// ones that read a chosen set of CAs (servers, ssh, connect).
var caScoped = map[string]bool{
	"ssh": true, "connect": true, "servers": true, "cert": true, "log": true, "status": true,
	"login": true, "enroll": true, "unenroll": true, "logout": true, "sync-config": true,
}

// caGroup is `sshtrust ca ...`.
var caGroup = agent.CmdSpec{Name: "ca", Desc: "Quản lý các CA mà sshtrust kết nối (mỗi CA là một profile)",
	Long: `Mỗi CA có tên (profile), token, khóa thiết bị và chứng chỉ riêng; cùng một máy có thể dùng nhiều CA.
Tên mặc định lấy từ tên máy của ca_url (trust-dev.example.com -> trust-dev), trùng thì thêm -2.
Lệnh chỉ làm việc với một CA (login, enroll, cert, status, unenroll, logout, log) dùng --ca <tên|url>,
hoặc biến SSHTRUST_CA, hoặc CA mặc định; có đúng một CA thì dùng nó.
servers, ssh, connect gộp server của mọi CA.`,
	Subs: []agent.CmdSpec{
		{Name: "add", Desc: "Thêm một CA", Usage: "<ca_url> [--name TÊN]", Args: []agent.ArgKind{agent.ArgFree},
			Long:  "Lấy host_pattern từ CA ngay; nếu trùng host_pattern với một CA khác thì từ chối (không ghi gì).\nCA không trả lời thì vẫn thêm và kiểm tra ở lần đăng nhập sau.",
			Flags: []agent.FlagSpec{{Name: "name", Desc: "tên profile (chữ thường, số, '-'; tối đa 32 ký tự)", Takes: true, Meta: "TÊN"}}},
		{Name: "list", Desc: "Liệt kê các CA", Flags: []agent.FlagSpec{{Name: "json", Desc: "xuất JSON"}}},
		{Name: "remove", Desc: "Xóa một CA khỏi máy này (thu hồi thiết bị ở CA trước, rồi xóa khóa, token, chứng chỉ)", Usage: "<tên> [--local] [--yes]",
			Args: []agent.ArgKind{agent.ArgFree},
			Long: "Như `unenroll` rồi xóa profile. CA không thu hồi được thì không xóa gì. --local chỉ xóa cục bộ.",
			Flags: []agent.FlagSpec{
				{Name: "local", Desc: "không liên hệ CA: chỉ xóa cục bộ"},
				{Name: "yes", Short: "y", Desc: "không hỏi xác nhận (bắt buộc khi không có terminal)"},
			}},
		{Name: "default", Desc: "Đặt CA mặc định", Usage: "<tên>", Args: []agent.ArgKind{agent.ArgFree}},
	}}
