# Cấu hình client lấy từ CA (`/v1/client-config`)

Ngôn ngữ: Tiếng Việt · [English](../../en/dev/client-config.md)

Client CHỈ có một thứ để nhập: `ca_url` (`sshtrust ca add <ca_url>`, hoặc đặt `SSHTRUST_CA_URL`; mỗi CA là một profile, xem [nhiều CA](../user/multi-ca.md)). `issuer`, `client_id` và `host_pattern` không còn cấu hình được ở client: client gọi `GET <ca_url>/v1/client-config` (công khai; CLI và app macOS dùng `platform=desktop`, app iOS dùng `platform=ios`) và lấy từ CA.

## Các trường

- `client_id`: khóa `keycloak.client_id` của CA (mặc định `sshtrust-client`). App iOS dùng `keycloak.ios_client_id`; trống thì dùng `keycloak.client_id`. Production nên đặt `keycloak.ios_client_id` riêng (chỉ redirect `sshtrust://callback`, tắt device grant).
- `host_pattern`: `host_allow` hiệu lực ∪ hostnames của `policy.hosts`. Endpoint công khai nên lộ tên/IP chính xác của các máy đó; đặt `expose_host_pattern: false` trong ca.yaml để tắt. Khi đó client không ghi `@cert-authority` và không ép host cert (host chưa có cert vẫn dùng TOFU), còn app iOS không xác minh được host key. Client không bao giờ dùng `*` làm mặc định.
- `required_acr` (API 0.15.0): giá trị `policy.required_acr`, vắng khi là `none`. Client gửi nó làm `acr_values` lúc đăng nhập để Keycloak step-up MFA; nếu không, token không đạt acr và principal nhạy cảm bị từ chối.

## Cache và chọn lọc

- Cache 12 giờ ở `~/.sshtrust/profiles/<tên>/discovery.json`; `sshtrust login` luôn lấy mới; cache cũ chỉ dùng khi CA lỗi mạng/5xx và tối đa 7 ngày.
- Chỉ dùng `https` (`http` chỉ cho localhost).
- Token đăng nhập gắn với `issuer` + `client_id`: nếu CA đổi issuer, client xóa token cục bộ và yêu cầu `sshtrust login` lại, không gửi refresh/revoke tới issuer mới.

## Mô hình tin cậy

Tin cậy issuer giờ bằng tin cậy kênh TLS tới CA (không còn ghim phía client; cố ý, đã cân nhắc). Ai kiểm soát phản hồi `/v1/client-config` (proxy/tunnel đứng trước CA, chứng chỉ TLS của host CA) chọn được trang đăng nhập cho mọi client, nên phải bảo vệ kỹ lớp đứng trước CA.

## Thay đổi phá vỡ so với bản trước

- Các khóa `issuer`/`client_id`/`host_pattern` trong `config.json` bị bỏ qua và biến mất ở lần ghi kế tiếp.
- `SSHTRUST_ISSUER`/`SSHTRUST_CLIENT_ID`/`SSHTRUST_HOST_PATTERN` bị bỏ qua (kèm cảnh báo).
- CA đời cũ chưa có `/v1/client-config` (API < 0.11.0; iOS cần ≥ 0.12.0) không dùng được: nâng CA trước.
- Token cũ chưa gắn issuer bị xóa (đăng nhập lại một lần) trừ khi đã có cache discovery khớp.
