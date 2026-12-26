# RadminNew — Virtual LAN Gaming (Rust + Wintun + Full Mesh P2P)

Ứng dụng mạng LAN ảo siêu nhẹ viết bằng **Rust**, thiết kế chuyên cho việc **chơi game LAN với nhiều bạn bè cùng lúc** (Minecraft, AOE, Warcraft III, CS 1.6, Terraria, Factorio...) — **không cần mở port router, không cần Playit.gg, không cần chạy server riêng**.

## Tính năng nổi bật
- **⚡ P2P Full Mesh không cần Server (Mặc định)**:
  - Hỗ trợ **nhiều máy cùng lúc** trong 1 phòng (mọi máy nối thẳng P2P với nhau).
  - Tự dò địa chỉ Public UDP qua **Google / Cloudflare STUN** và trao đổi mã phòng qua kênh mã hóa đầu cuối (ChaCha20-Poly1305).
  - **Không cần mở port router, không cần Playit.gg, không cần bật server.**
- **Card mạng ảo Wintun** (cùng lõi với WireGuard): Xử lý gói tin cực nhanh, tốn ~15MB RAM, ping sát mạng gốc.
- **Hỗ trợ LAN Broadcast & Multicast**: Tự động chuyển tiếp `255.255.255.255`, `10.66.0.255`, `224.0.0.0/4` để game LAN tự hiện phòng.
- **Tùy chọn Server riêng (VPS / LAN)**: Vẫn giữ sẵn `radminnew-server` + `Dockerfile` nếu bạn muốn tự chạy Relay riêng cho trường hợp mạng 4G/CGNAT nặng.

---

## Cách dùng cực nhanh (Chơi với nhiều bạn bè)

### Trên máy của bạn
1. Nhấp đúp **[start-client.bat](start-client.bat)** (bấm **Yes** quyền Administrator để tạo card mạng ảo `RadminNew LAN`).
2. Giữ nguyên chế độ **⚡ P2P Tự động (Không cần Server / Không mở port)**.
3. Nhập tên của bạn + Tên phòng → bấm **Tạo phòng & Kết nối**.
4. Copy **Mã phòng** (vd: `RN-4K9PX`) gửi cho bạn bè.

### Gửi cho bạn bè (nhiều máy đều làm giống nhau)
Nén thư mục **`gui-ban-be`** (đã đóng gói sẵn `radminnew-client.exe` + `wintun.dll` + `Chay-RadminNew.bat`) gửi cho bạn bè qua Zalo/Discord:
1. Bạn bè giải nén → nhấp đúp **`Chay-RadminNew.bat`** (bấm **Yes** quyền Admin).
2. Chọn tab **Vào phòng bạn bè** → dán **Mã phòng** (và mật khẩu nếu có) → bấm **Vào phòng ngay**.
3. Đợi vài giây để các máy hiện **⚡ P2P Trực tiếp** và Ping (ms) → vào game chọn mục **LAN** (hoặc nhập IP ảo `10.66.0.1` của chủ phòng) là chiến!

---

## Lưu ý nhỏ khi chơi game LAN
- Nếu bạn bè không thấy phòng LAN hoặc không ping được `10.66.0.x`, hãy kiểm tra **Windows Defender Firewall** đã bấm **Allow** cho game chưa.
- Nếu muốn build lại bản Release sau khi chỉnh sửa code:
  ```powershell
  cargo build --release -p radminnew-client
  ```
