# Chính sách bảo mật cho hệ thống LMS

> Hệ thống quản lý học tập (LMS) với 4 loại tài khoản: **Sinh viên (Student)**, **Giảng viên (Teacher)**, **Quản lý đào tạo (Training Manager)**, **Quản trị viên (Admin)**. Xác thực bằng **JWT**, mật khẩu lưu bằng **Bcrypt**.

---

## 1. Chính sách mật khẩu

| Tiêu chí | Chính sách | Lý do |
|---|---|---|
| **Độ dài tối thiểu** | Tối thiểu **8 ký tự**, tối đa 64 ký tự | 8 ký tự là chuẩn tối thiểu phổ biến (OWASP); càng dài càng khó brute force |
| **Chữ hoa / chữ thường** | **Bắt buộc** có ít nhất 1 chữ hoa và 1 chữ thường | Tăng không gian tổ hợp mật khẩu |
| **Chữ số** | **Bắt buộc** có ít nhất 1 chữ số | Tăng không gian tổ hợp mật khẩu |
| **Ký tự đặc biệt** | **Không bắt buộc** (khuyến khích nếu người dùng tự thêm) | OWASP 2021 không còn bắt buộc chuỗi ký tự phức tạp vì khó nhớ → dễ bị ghi giấy; ưu tiên mật khẩu dài hơn là phức tạp |
| **Cấm mật khẩu yếu** | Chặn: `123456`, `password`, tên/email người dùng, mật khẩu trùng email | Chống dictionary attack / credential stuffing |
| **Tái sử dụng mật khẩu cũ** | **Không cho phép** — giữ lịch sử **5 mật khẩu gần nhất** (so bằng `bcrypt.checkpw`), không trùng thì mới chấp nhận | Tránh người dùng đảo qua đảo lại 2–3 mật khẩu |
| **Xử lý nhập sai nhiều lần** | Bcrypt chậm có chủ đích (cost 12 ≈ 250ms) × rate limit **5 lần/phút/IP** → quá giới hạn: **429 Too Many Requests**; nhập sai **5 lần** → khóa tạm 15 phút (xem §3) | Vô hiệu hóa brute force |
| **Lưu trữ** | Chỉ lưu **hash** `$2b$12$...` (bcrypt tự thêm salt ngẫu nhiên), không bao giờ lưu plaintext | DB lộ → kẻ xấu không thể đọc lại mật khẩu |
| **Đổi mật khẩu** | Yêu cầu nhập lại mật khẩu cũ; mật khẩu mới không trùng mật khẩu cũ; sau khi đổi → **vô hiệu hóa toàn bộ token cũ** (tăng `token_version`, xem §2.3) | Thu hồi phiên đăng nhập cũ nếu tài khoản bị chiếm |

---

## 2. Chính sách Access Token (JWT)

### 2.1 Thời gian tồn tại

| Token | Thời gian | Mục đích |
|---|---|---|
| **Access Token** | **30 phút** (`exp = now + timedelta(minutes=30)`) | Xác thực mỗi request; hạn ngắn để giảm thiệt hại nếu token bị lộ |
| **Refresh Token** | **7 ngày**, chỉ dùng ở endpoint `/refresh`, **có thể thu hồi** | Đăng nhập lại tự động mà không phải nhập mật khẩu |

> Nếu chỉ có 1 loại token: thời gian sống **30 phút** là điểm cân bằng giữa trải nghiệm và bảo mật. Hết hạn phải đăng nhập lại.

### 2.2 Nội dung Payload

**Được phép lưu** (thông tin định danh, không nhạy cảm):

| Claim | Giá trị | Ghi chú |
|---|---|---|
| `sub` | `user.id` | ⭐ Định danh ổn định, **không** dùng email (email có thể đổi) |
| `role` | `student` / `teacher` / `training_manager` / `admin` | Chỉ để phân quyền nhanh; **role thật lấy từ DB mỗi request** |
| `iat` | thời điểm phát hành | |
| `exp` | thời điểm hết hạn | Bắt buộc có — thiếu là token vĩnh viễn |
| `jti` | token id ngẫu nhiên | Dùng để thu hồi token khi cần (đưa vào denylist) |
| `token_version` | số nguyên | Tăng lên khi đổi mật khẩu / khóa tài khoản → token cũ vô hiệu |

**Tuyệt đối không được lưu:**

- ❌ Mật khẩu / hash mật khẩu — payload chỉ là **base64, ai cũng giải mã đọc được**
- ❌ SECRET_KEY / khóa ký
- ❌ Số CMND/CCCD, số điện thoại, email, địa chỉ, điểm số, thông tin cá nhân nhạy cảm
- ❌ Thông tin có thể thay đổi và dùng để phân quyền (vai trò quyết định) — phải đọc từ DB

### 2.3 Xử lý khi token hết hạn

```
Request có token → jwt.decode lỗi ExpiredSignatureError
        │
        ▼
Server trả 401 + header WWW-Authenticate: Bearer
        │
        ▼
Client phát hiện 401 → gọi POST /refresh kèm refresh token
        │
        ├─ Refresh token hợp lệ, chưa bị thu hồi
        │      → cấp access token mới (30 phút) → thử lại request
        │
        └─ Refresh token hết hạn / bị thu hồi
               → 401 → client xóa token, đưa user về trang đăng nhập
```

### 2.4 Xử lý khi tài khoản bị khóa nhưng token còn hạn

JWT là **stateless** — server không tự biết token bị "rách" nếu chỉ kiểm tra chữ ký. Vì vậy:

1. **Kiểm tra trạng thái tài khoản mỗi request** (bắt buộc):
   `get_current_user` sau khi `jwt.decode` thành công sẽ `SELECT * FROM users WHERE id = sub` và kiểm tra `is_active == True` và `is_locked == False`. Tài khoản bị khóa → trả **403/401 ngay lập tức**, dù token vẫn còn hạn.
2. **Tăng `token_version` khi khóa tài khoản / đổi mật khẩu**:
   Server so `token_version` trong token với giá trị trong DB. Không khớp → token cũ bị từ chối → **token cũ vô hiệu ngay lập tức**, không cần chờ hết hạn.
3. **Denylist (tùy chọn)**: với token đặc biệt nhạy cảm, lưu `jti` vào bảng `revoked_tokens` khi khóa tài khoản để chặn triệt để.

> ⚠️ Không bao giờ tin `role` trong token để phân quyền. Luôn lấy `role` **trực tiếp từ DB** — nếu quyền bị đổi/kể cả tài khoản bị khóa, hiệu lực ngay.

---

## 3. Chính sách đăng nhập

| Tiêu chí | Chính sách |
|---|---|
| **Số lần đăng nhập sai** | **5 lần sai liên tiếp** → khóa tài khoản tạm thời |
| **Thời gian khóa** | Khóa **15 phút** (lần 1); nhập sai tiếp khi hết khóa → tăng gấp đôi (30 → 60 phút…) tối đa 24h; Admin có thể mở khóa thủ công |
| **Rate limiting** | **5 lần/phút/IP** trên `/login` → quá: **429 Too Many Requests** |
| **Lịch sử đăng nhập** | **Có lưu** — bảng `login_history`: user, thời gian, IP, User-Agent, thiết bị, kết quả (thành công/thất bại). Giữ tối thiểu 90 ngày |
| **Thông báo thiết bị lạ** | **Có** — lưu vân tay thiết bị (User-Agent + IP + mã thiết bị). Đăng nhập từ thiết bị/IP chưa từng thấy → gửi **email thông báo** kèm lựa chọn "Đây là tôi" / "Không phải tôi" (vô hiệu hóa phiên) |
| **Thông báo lỗi** | Trả chung **"Sai email hoặc mật khẩu"** (401), luôn chạy `checkpw` kể cả user không tồn tại → chống **user enumeration** |
| **HTTPS bắt buộc** | Token chỉ truyền qua **HTTPS/TLS**, lưu ở `localStorage`/memory có kiểm soát, không đưa vào URL, không đặt trong cookie thiếu `Secure; HttpOnly` |

---

## 4. Chính sách phân quyền (Role-based Access Control)

> Nguyên tắc: **xác thực trước, phân quyền sau**. Mỗi endpoint khai báo role được phép; server đối chiếu `role` của user (**từ DB**, không phải từ token) với danh sách cho phép.

### 4.1 Ma trận quyền chức năng chính

| Chức năng | Student | Teacher | Training Manager | Admin |
|---|---|---|---|---|
| Xem thông tin cá nhân | ✅ Có | ✅ Có | ✅ Có | ✅ Có |
| Xem điểm cá nhân | ✅ Có | ❌ Không | ✅ Có | ✅ Có |
| Nhập điểm | ❌ Không | ✅ Có | ✅ Có | ✅ Có |
| Quản lý tài khoản | ❌ Không | ❌ Không | ⚠️ Hạn chế | ✅ Có |

### 4.2 Giải thích & bổ sung chi tiết

| Chức năng | Phân quyền cụ thể |
|---|---|
| **Xem thông tin cá nhân** | Ai cũng xem được của mình. Teacher/Training Manager/Admin được xem thông tin cơ bản của người khác phục vụ công việc (tên, lớp, email) |
| **Xem điểm cá nhân** | Student: **chỉ điểm của mình** (ràng buộc `user.id == resource.owner_id`). Training Manager & Admin: xem điểm của mọi sinh viên. Teacher: **không** có quyền xem điểm — chỉ được nhập điểm cho lớp mình phụ trách |
| **Nhập điểm** | Teacher: chỉ nhập điểm cho **lớp/môn mình được phân công** (object-level). Training Manager & Admin: nhập/sửa điểm mọi lớp. Sau khi điểm được **duyệt/lock** → chỉ Admin mới sửa, mọi thay đổi phải ghi log |
| **Quản lý tài khoản** | Training Manager: **hạn chế** — chỉ tạo/mở khóa/sửa tài khoản **Student & Teacher**, không được động vào tài khoản Admin hay Training Manager khác. Admin: toàn quyền CRUD mọi tài khoản + phân quyền + xem log |
| **Bổ sung** | Admin: quản trị hệ thống, cấu hình, báo cáo, xem `login_history`. Training Manager: lập kế hoạch đào tạo, xem thống kê toàn trường. Teacher: quản lý lớp học phần, tài liệu môn mình dạy |

> **Object-level security:** không đủ để có role đúng — mỗi truy vấn phải kiểm tra **chủ sở hữu** (sinh viên chỉ xem điểm của mình, giảng viên chỉ nhập điểm lớp mình) để chống truy cập trái phép theo ID (IDOR).

### 4.3 Cách triển khai

- **`get_current_user`** = lá chắn xác thực: `jwt.decode` → tìm user theo `sub` → kiểm tra `is_active`/`is_locked` → trả user.
- **`require_roles("teacher", "training_manager", "admin")`** = lá chắn phân quyền, đặt sau `get_current_user`: đối chiếu `user.role` (từ DB) → sai role: **403 Forbidden**.
- Ví dụ: `POST /grades` → `Depends(require_roles("teacher", ...))`; `GET /students/{id}/grades` → Student chỉ được khi `id == current_user.id`.

---

## 5. Sơ đồ luồng xác thực

### 5.1 Đăng nhập (nhận token)

```
CLIENT gửi: POST /login
body: { "email": "...", "password": "..." }
        │
        ▼
①  Kiểm tra email (Pydantic validate định dạng)
   - email sai định dạng → 422
        │
        ▼
②  SELECT * FROM users WHERE email = ?
   - không có user → dùng DUMMY_HASH để chạy tiếp (chống lộ email tồn tại)
        │
        ▼
③  bcrypt.checkpw(mật_khẩu_gõ_vào, stored_hash)
   - checkpw tự tách salt từ $2b$12$... → băm lại → so khớp
   - chậm ~250ms có chủ đích → chống brute force
        │
        ▼
④  Kiểm tra trạng thái tài khoản
   - is_active == True?  is_locked == False?
   - bị khóa / bị vô hiệu → 403 "Tài khoản đã bị khóa"
        │
        ▼
⑤  Sinh Access Token (JWT)
   payload = { sub: "7", role: "teacher", iat: now,
               exp: now + 30 phút, jti: "abc...", token_version: 3 }
   chữ ký = HMAC-SHA256(payload, JWT_SECRET)   ← "đóng dấu"
        │
        ▼
⑥  Trả về: { "access_token": "eyJhbGci...", "token_type": "bearer",
             "expires_in": 1800 }
   Client lưu token (memory/localStorage bảo mật), không ghi vào log
```

### 5.2 Gọi API có bảo vệ (server kiểm tra token)

```
GET /grades   +   Header: Authorization: Bearer <token>
        │
        ▼
①  Server kiểm tra token (get_current_user)
   1. jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
      - chữ ký không khớp (token bị sửa / ký bằng secret khác) → 401
      - exp đã qua (hết hạn 30 phút) → 401
      - jti nằm trong denylist → 401
   2. SELECT * FROM users WHERE id = sub
      - user không tồn tại → 401
      - is_active == False / is_locked == True → 403
      - token_version trong token != token_version trong DB → 401
        │
        ▼
②  Phân quyền (require_roles)
   - role từ DB đọc trực tiếp, đối chiếu danh sách được phép
   - sai role → 403 Forbidden
        │
        ▼
③  Object-level check (chủ sở hữu / phạm vi)
   - Student chỉ lấy điểm của mình; Teacher chỉ lớp mình phụ trách
        │
        ▼
④  Cho phép truy cập → endpoint xử lý và trả dữ liệu
   (không đủ quyền / không phải chủ sở hữu → 403, từ chối truy cập)
```

---

## 6. Tóm tắt các nguy cơ được chính sách ngăn chặn

| Nguy cơ | Cách chặn |
|---|---|
| Brute force mật khẩu | Bcrypt cost 12 + rate limit 5 lần/phút + khóa 5 lần sai |
| User enumeration | Trả lỗi chung "Sai email hoặc mật khẩu" + DUMMY_HASH |
| Lộ mật khẩu khi DB bị đánh cắp | Chỉ lưu bcrypt hash có salt |
| Token bị lộ dùng mãi mãi | `exp` 30 phút + refresh token 7 ngày có thể thu hồi |
| Giả mạo/sửa token | Chữ ký HMAC-SHA256 với SECRET_KEY (lấy từ `.env`, dài ≥ 64 ký tự ngẫu nhiên) |
| Đọc bí mật từ token | Không đặt mật khẩu/thông tin nhạy cảm vào payload |
| Tài khoản bị khóa nhưng token còn hạn | Kiểm tra `is_active`/`is_locked`/`token_version` mỗi request |
| Leo quyền / truy cập chức năng không được phép | `require_roles` từ role trong DB + object-level check |
