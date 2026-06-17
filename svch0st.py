import time
import sys
import os
import socket
import threading

# Ghi nhận log mô phỏng hành vi đáng ngờ
print("[*] Đang khởi chạy tiến trình ngầm hệ thống giả lập (svch0st)...")
print(f"[*] PID của tiến trình: {os.getpid()}")
print("[*] Vị trí chạy tệp: " + os.path.abspath(__file__))

def simulate_network():
    """Mô phỏng kết nối mạng để hệ thống heuristics phát hiện"""
    try:
        # Lắng nghe trên một cổng ngẫu nhiên để mô phỏng mở cổng backdoor
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(('127.0.0.1', 44444))
        server.listen(1)
        print("[*] [Mô phỏng] Đang mở cổng backdoor lắng nghe tại 127.0.0.1:44444...")
        while True:
            conn, addr = server.accept()
            conn.close()
    except Exception as e:
        # Nếu cổng 44444 bị chiếm, thử cổng khác
        try:
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server.bind(('127.0.0.1', 44445))
            server.listen(1)
            print("[*] [Mô phỏng] Đang mở cổng backdoor lắng nghe tại 127.0.0.1:44445...")
            while True:
                conn, addr = server.accept()
                conn.close()
        except:
            pass

def simulate_file_activity():
    """Mô phỏng hành vi ghi file tạm liên tục để tạo dấu vết"""
    temp_dir = os.environ.get("TEMP", "C:\\Temp")
    temp_file = os.path.join(temp_dir, "svch0st_payload.tmp")
    try:
        while True:
            with open(temp_file, "a") as f:
                f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] Simulated malware checkin...\n")
            time.sleep(10)
    except:
        pass

# Khởi chạy các luồng mô phỏng
t1 = threading.Thread(target=simulate_network, daemon=True)
t2 = threading.Thread(target=simulate_file_activity, daemon=True)
t1.start()
t2.start()

try:
    while True:
        # Giả lập hành vi chạy ngầm chính
        time.sleep(2)
except KeyboardInterrupt:
    print("\n[-] Đã dừng tiến trình giả lập svch0st.")
    sys.exit()
