# Bảng thuật ngữ SSHTrust (vi/en)

Bảng này là nguồn tham chiếu khi viết catalog cho admin portal, CLI/agent và các ứng dụng Apple/Android. Tên định danh, mã lỗi, lệnh và cờ không dịch.

| Tiếng Việt | English | Quy ước sử dụng |
| --- | --- | --- |
| thiết bị | device | Thiết bị đã đăng ký với CA. |
| máy chủ | server | SSH server/host do người dùng quản lý. |
| chứng chỉ | certificate | SSH certificate, không dùng “credential” cho chứng chỉ SSH. |
| khóa | key | Khóa mật mã; phân biệt với “key” trong khóa bản dịch bằng ngữ cảnh. |
| thu hồi | revoke / revoked | Động từ “revoke”, trạng thái “revoked”. |
| duyệt | approve / approved | Quyết định cho phép thiết bị hoặc yêu cầu. |
| từ chối | deny / denied | Quyết định không cho phép; không dùng “reject” cho policy decision. |
| cấp quyền | grant / granted | Quyền truy cập hoặc principal được cấp. |
| quyền | permission / grant | Dùng “permission” cho khả năng; “grant” cho bản ghi/quyết định cấp quyền. |
| tài khoản | account | Tài khoản người dùng hoặc account OIDC. |
| người dùng | user | Người dùng trong portal hoặc danh tính OIDC. |
| principal | principal | Giữ nguyên khi nói về principal SSH. |
| tên đăng nhập ưu tiên | preferred username | Trường OIDC `preferred_username`; giữ tên trường trong code. |
| mã thiết bị | device ID | Định danh thiết bị; không dịch giá trị. |
| mã lỗi | error code | Mã snake_case ổn định từ CA; không dịch giá trị. |
| lý do | reason | Nội dung lý do audit/policy; chỉ dịch khi có khóa đã biết. |
| nhật ký kiểm toán | audit log | Dữ liệu audit lưu giữ nguyên; chỉ dịch khi hiển thị. |
| nhóm máy chủ | server group | Nhóm các máy chủ theo thẻ. |
| trạng thái | status | Nhãn trạng thái hiển thị; giá trị API không đổi. |
| đang hoạt động | active | Trạng thái thiết bị/chứng chỉ. |
| đang chờ | pending | Trạng thái chờ quyết định. |
| bị vô hiệu hóa | disabled | Trạng thái bị tắt; phân biệt với `revoked`. |
| hết hạn | expired | Chứng chỉ hoặc yêu cầu đã quá hạn. |
| sản xuất | production | Trong giao diện có thể ghi “production”; giá trị `prod` không dịch. |
| môi trường | environment | Môi trường CA/gateway. |
| xác nhận | confirmation | Bước yêu cầu người dùng xác nhận thao tác nguy hiểm. |
| đăng nhập | sign in / login | Dùng “sign in” trong nút UI, “login” khi nói tên lệnh/API. |
| đăng xuất | sign out / logout | Dùng “sign out” trong UI, “logout” khi nói tên lệnh/API. |
| làm mới | refresh | Tải lại dữ liệu hiển thị. |
| tải xuống | download | Tải tệp hoặc dữ liệu về máy. |
| máy khách | client | Thành phần gọi CA hoặc SSH server. |
| tác nhân | agent | `sshtrust-agent`; giữ “agent” trong tên sản phẩm/kỹ thuật. |
| vùng an toàn phần cứng | Secure Enclave | Tên công nghệ Apple, không dịch. |
| kho khóa | key store | Nơi lưu khóa; viết “keystore” trong tên API Android. |
| chứng thực | attestation | Bằng chứng thuộc tính phần cứng/khóa. |
| bằng chứng sở hữu khóa | proof of possession | Viết đầy đủ khi giải thích, PoP trong tên kỹ thuật. |
| máy chủ lưu trữ | host | Dùng “host” khi nói SSH host hoặc host certificate. |
| sê-ri | serial | Số sê-ri chứng chỉ; giá trị không dịch. |
| thời hạn sống | TTL | Giữ nguyên viết tắt TTL. |

## Quy tắc bản dịch

- `vi` là catalog gốc và dự phòng cuối; `en` phải có cùng khóa và placeholder.
- Không dịch `KeyID`, hostname, username, principal, đường dẫn, lệnh, cờ, tên biến môi trường, `prod`, mã lỗi hoặc giá trị API.
- Cảnh báo production, thu hồi, xóa và xác nhận gõ lại tên máy chủ phải được duyệt thủ công trước khi phát hành.
- Không ghép câu bằng nối chuỗi. Dùng placeholder có tên (`{{name}}`, `{{count}}`) hoặc tham số định vị khi nền tảng yêu cầu.
- Chuỗi nhận từ CA hoặc mạng không được dùng làm format string; sanitize giá trị sau khi chèn vào bản dịch.
