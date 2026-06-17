# 🛡️ EDR System Monitor & Web Browser Auditor

Hệ thống giám sát Endpoint Detection and Response (EDR) thu nhỏ, cho phép theo dõi tài nguyên phần cứng, tiến trình hệ thống và lịch sử duyệt web theo thời gian thực. Dự án được xây dựng phục vụ cho mục đích học tập, nghiên cứu mã độc (Malware Simulation) và kiểm toán an toàn thông tin trên thiết bị Windows.

---

## 🚀 Tính Năng Chính

### 1. Giám Sát Tiến Trình Hệ Thống (System Process Monitoring)
* **Quét thời gian thực:** Liệt kê toàn bộ tiến trình (`PID`, `Name`, `User`, `Status`) đang chạy trên hệ điều hành Windows.
* **Heuristics Phân Tích Độc Hại:** Tự động chấm điểm nguy cơ (`Score 0 - 100`) và phân loại tiến trình thành 3 cấp độ: **An toàn (Safe)**, **Cảnh báo (Warning)**, và **Nguy hiểm (Critical)**.
* **Phát hiện kỹ thuật ngụy trang:** Nhận diện các hành vi đổi tên tệp (Spoofing), chạy từ đường dẫn bất thường (Suspicious Path như Temp, Downloads), hoặc giả mạo tiến trình gốc của hệ thống (`svchost.exe`, `lsass.exe`).
* **Tương tác trực tiếp:** Hỗ trợ Đóng băng (`Suspend`), Rã băng (`Resume`), hoặc Tiêu diệt (`Kill`) tiến trình ngay trên giao diện Web.

### 2. Giám Sát Đường Dẫn Web (Web Browser History Auditor)
* **Hỗ trợ đa trình duyệt:** Đọc và phân tích lịch sử duyệt web thực tế từ 3 trình duyệt phổ biến: **Google Chrome**, **Microsoft Edge**, và **Cốc Cốc** thẳng hàng trực quan trên giao diện Grid.
* **Kiểm tra an toàn URL:** Phát hiện các liên kết không mã hóa (HTTP), liên kết tải trực tiếp tệp thực thi nguy hiểm (`.exe`, `.bat`, `.ps1`), hoặc truy cập qua IP trực tiếp thay vì tên miền.

### 3. Dashboard Tiện Ích & Giả Lập (Malware Simulator)
* Hiển thị trực quan phần trăm tiêu thụ **CPU thực tế** (đo theo mẫu chu kỳ nhịp xung tránh kẹt số), **RAM đã dùng**, và **Điểm sức khỏe thiết bị (%)**.
* Tích hợp bộ công cụ kích hoạt tiến trình giả lập độc hại (`svch0st.py` hoặc `cmd_fake.exe`) để kiểm thử khả năng phát hiện của EDR.

---

## 🛠️ Công Nghệ Sử Dụng

* **Backend:** Python 3.x, Flask (Web Server), `psutil` (Giao tiếp nhân hệ điều hành), `sqlite3` (Đọc cơ sở dữ liệu trình duyệt).
* **Frontend:** HTML5, CSS3, Bootstrap 5 (Hệ thống Grid chia cột tối ưu `col-md-4` cho 3 trình duyệt), JavaScript (Axios API Call & Render DOM).
* **Fonts & Icons:** FontAwesome v6 (Thẻ nhận diện thương hiệu trình duyệt Chrome, Edge, Cốc Cốc).

---

## 📂 Cấu Trúc Thư Mục Dự Án

```text
📁 edr-system-monitor/
│
├── 📁 templates/
│   └── 📄 index.html          # Giao diện chính của Dashboard (Bootstrap 5)
│
├── 📁 static/
│   ├── 📄 style.css           # Custom giao diện và màu sắc Dark Mode cho EDR
│   └── 📄 script.js           # Xử lý gọi API AXIOS cập nhật dữ liệu mỗi 3 giây
│
├── 📄 app.py                  # Mã nguồn Backend Flask chính (Xử lý logic, quét dữ liệu)
├── 📄 svch0st.py              # Script phục vụ kịch bản giả lập mã độc ngầm
└── 📄 README.md               # Tài liệu hướng dẫn dự án (File này)
```
💻 Hướng Dẫn Cài Đặt & Khởi Chạy
1. Yêu cầu hệ thống
Hệ điều hành: Windows 10 / 11 (Do các hàm đọc cấu trúc thư mục duyệt web và tiến trình thiết kế riêng cho Windows).

Đã cài đặt Python 3.8+.

2. Cài đặt các thư viện phụ thuộc
Mở Terminal/CMD tại thư mục gốc của dự án và chạy lệnh sau để cài đặt thư viện hệ thống:

```Bash
pip install flask psutil
```
3. Khởi chạy ứng dụng
Để hệ thống EDR có đầy đủ quyền quét sâu vào các tiến trình chạy ngầm hệ thống (SYSTEM) và không bị lỗi từ chối truy cập, hãy mở CMD bằng quyền Administrator (Run as Administrator) và chạy lệnh:

```Bash
python app.py
```
Sau khi màn hình Console thông báo khởi động thành công, hãy mở trình duyệt bất kỳ và truy cập đường dẫn:

Plaintext
[http://127.0.0.1:5000](http://127.0.0.1:5000)
