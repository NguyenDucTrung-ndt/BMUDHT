import ctypes
import os
import psutil
import getpass
import time
import subprocess
import shutil
import sys
import sqlite3
import re
import warnings
from flask import Flask, render_template, jsonify, request

# Suppress DeprecationWarnings from external libraries (e.g. psutil connections)
warnings.filterwarnings("ignore", category=DeprecationWarning)

# Reconfigure stdout/stderr encoding to UTF-8 for Windows command prompt compatibility
if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8')
        sys.stderr.reconfigure(encoding='utf-8')
    except:
        pass

app = Flask(__name__)

# Ghi lại thời điểm bắt đầu chạy chương trình (Dấu mốc thời gian)
# Chỉ những tiến trình sinh ra SAU thời điểm này mới được hiển thị mặc định
MONITOR_START_TIME = time.time()

# Danh sách chứa các PID đã bị tạm dừng để quản lý trạng thái
SUSPENDED_PIDS = set()

# Lịch sử các hành động của hệ thống (Logs)
SYSTEM_LOGS = [
    {"time": time.strftime('%H:%M:%S'), "type": "info", "message": "Hệ thống EDR giám sát khởi động thành công."}
]

def add_log(log_type, message):
    SYSTEM_LOGS.append({
        "time": time.strftime('%H:%M:%S'),
        "type": log_type,
        "message": message
    })
    if len(SYSTEM_LOGS) > 100:
        SYSTEM_LOGS.pop(0)

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except:
        return False

def prepare_cmd_fake():
    root_dir = os.path.dirname(os.path.abspath(__file__))
    dest = os.path.join(root_dir, "cmd_fake.exe")
    if not os.path.exists(dest):
        try:
            src = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "cmd.exe")
            if os.path.exists(src):
                shutil.copy(src, dest)
                add_log("info", "Hệ thống tự động sao chép cmd_fake.exe phục vụ mô phỏng.")
        except Exception as e:
            add_log("warning", f"Không thể tự động sao chép cmd_fake.exe: {e}")

# Heuristics cho Tiến Trình
def analyze_process(proc):
    score = 0
    reasons = []
    labels = []
    
    try:
        info = proc.as_dict(attrs=['pid', 'name', 'exe', 'cmdline'])
        pid = info['pid']
        name = (info['name'] or "").lower()
        exe = (info['exe'] or "").lower()
        cmdline_list = info['cmdline'] or []
        cmdline = " ".join(cmdline_list).lower()
        
        # 1. Kiểm tra tiến trình mô phỏng độc hại đặc thù của dự án
        if "svch0st" in name or "svch0st" in cmdline:
            score = 95
            reasons.append("Tiến trình giả lập mã độc học tập (svch0st.py) đang hoạt động ngầm.")
            labels.append("Malware Sim")
            return score, "critical", reasons, labels

        if "cmd_fake" in name or "cmd_fake" in exe or "cmd_fake" in cmdline:
            score = 75
            reasons.append("Tiến trình giả lập Command Prompt bị đổi tên (cmd_fake.exe) nhằm ngụy trang tệp hệ thống.")
            labels.append("Spoofing Sim")
            return score, "warning", reasons, labels

        # 2. Heuristic: Name Typosquatting / Masquerading (Đổi tên giả mạo hệ thống)
        system_names = ["svchost.exe", "lsass.exe", "services.exe", "explorer.exe", "taskhostw.exe", "wininit.exe", "smss.exe", "csrss.exe"]
        for s_name in system_names:
            s_base = s_name.split('.')[0]
            if (s_base in name or name in s_base) and name != s_name and len(name) > 3:
                score += 50
                reasons.append(f"Tên tiến trình '{info['name']}' tương tự tiến trình hệ thống gốc '{s_name}' (Nghi vấn giả danh).")
                labels.append("Masquerading")
                break

        # 3. Heuristic: Tiến trình hệ thống chạy từ đường dẫn bất thường
        if name in system_names and exe:
            normalized_exe = exe.replace('\\', '/')
            if not ("c:/windows/system32" in normalized_exe or "c:/windows/syswow64" in normalized_exe or "c:/windows/explorer.exe" in normalized_exe):
                score += 55
                reasons.append(f"Tiến trình hệ thống quan trọng '{info['name']}' chạy từ thư mục không hợp lệ: '{info['exe']}' (Nguy cơ cao).")
                labels.append("Fake Path")

        # 4. Heuristic: Thực thi từ thư mục tạm hoặc thư mục tải về (Temp/Downloads/Public)
        if exe:
            normalized_exe = exe.replace('\\', '/')
            suspicious_paths = ["/appdata/local/temp", "/downloads", "/users/public", "/desktop"]
            for p in suspicious_paths:
                if p in normalized_exe:
                    score += 25
                    reasons.append(f"Tiến trình được chạy từ vùng thư mục tạm/tải về nguy hiểm: '{info['exe']}'.")
                    labels.append("Suspicious Path")
                    break

        # 5. Heuristic: Trình dịch lệnh chạy với tham số mã hóa hoặc mập mờ
        interpreter_names = ["python.exe", "pythonw.exe", "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "regsvr32.exe"]
        if name in interpreter_names and cmdline:
            suspicious_keywords = ["downloadstring", "bypass", "-nop", "-w hidden", "base64", "eval(", "exec(", "http://", "https://", "svch0st", "cmd_fake"]
            triggered = [kw for kw in suspicious_keywords if kw in cmdline]
            if triggered:
                score += 30
                reasons.append(f"Trình thực thi lệnh chứa từ khóa tham số đáng ngờ: {', '.join(triggered)}")
                labels.append("Suspicious Args")

        # 6. Heuristic: Kết nối mạng hoạt động (Ngoại trừ trình duyệt web và svchost thật)
        common_browsers = ["chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "brave.exe"]
        if name not in common_browsers and name not in ["svchost.exe", "system"]:
            try:
                conns = proc.connections()
                if conns:
                    established = [c for c in conns if c.status == 'ESTABLISHED' or c.status == 'LISTEN']
                    if established:
                        score += 20
                        reasons.append(f"Tiến trình có kết nối mạng đang hoạt động (Status: {established[0].status}).")
                        labels.append("Active Network")
            except:
                pass

    except Exception:
        pass

    score = min(score, 100)
    
    if score >= 70:
        level = "critical"
    elif score >= 40:
        level = "warning"
    else:
        level = "safe"
        
    return score, level, reasons, labels

# Heuristics cho URL Duyệt Web
def analyze_url(url):
    score = 0
    reasons = []
    labels = []
    
    url_lower = url.lower()
    
    # 1. Giao thức HTTP không bảo mật
    if url_lower.startswith("http://") and not url_lower.startswith("http://127.0.0.1") and not url_lower.startswith("http://localhost"):
        score += 15
        reasons.append("Đường dẫn sử dụng giao thức HTTP không mã hóa (Nguy cơ rò rỉ dữ liệu).")
        labels.append("HTTP Unencrypted")
        
    # 2. Tải trực tiếp tệp thực thi / kịch bản
    dangerous_extensions = [".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".zip", ".rar", ".7z"]
    for ext in dangerous_extensions:
        path_part = url_lower.split('?')[0]
        if path_part.endswith(ext):
            if ext in [".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".scr"]:
                score += 60
                reasons.append(f"Đường dẫn thực hiện tải xuống trực tiếp tệp thực thi/kịch bản nguy hiểm: '{ext}'")
                labels.append("Direct Download")
            else:
                score += 20
                reasons.append(f"Đường dẫn tải tệp lưu trữ nén: '{ext}' (Nghi ngờ chứa mã độc).")
                labels.append("Compressed DL")
            break
            
    # 3. Sử dụng IP Host thay vì Domain
    ip_pattern = r'https?://(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
    match = re.search(ip_pattern, url_lower)
    if match:
        ip = match.group(1)
        if not ip.startswith("127."):
            score += 40
            reasons.append(f"Truy cập trang web qua IP trực tiếp thay vì tên miền: '{ip}' (Hành vi của máy chủ C2/Phishing).")
            labels.append("IP Host")
            
    # 4. Từ khóa bảo mật nhạy cảm
    malicious_keywords = ["malware", "phishing", "bypass", "exploit", "hack", "crack", "keygen", "reverse-shell", "tor-network", "ransomware", "adclick", "webshell"]
    triggered_kws = [kw for kw in malicious_keywords if kw in url_lower]
    if triggered_kws:
        score += 25
        reasons.append(f"Đường dẫn chứa từ khóa độc hại/đáng ngờ: {', '.join(triggered_kws)}")
        labels.append("Suspicious Text")
        
    score = min(score, 100)
    
    if score >= 60:
        level = "critical"
    elif score >= 25:
        level = "warning"
    else:
        level = "safe"
        
    return score, level, reasons, labels

# Lấy lịch sử trình duyệt Chrome & Edge & Cốc Cốc và phân tách riêng biệt
def get_browser_history():
    username = getpass.getuser()
    user_dir = f"C:\\Users\\{username}"
    
    paths = {
        "Google Chrome": os.path.join(user_dir, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "History"),
        "Microsoft Edge": os.path.join(user_dir, "AppData", "Local", "Microsoft", "Edge", "User Data", "Default", "History"),
        "CocCoc": os.path.join(user_dir, "AppData", "Local", "CocCoc", "Browser", "User Data", "Default", "History")
    }

    
    result = {
        "chrome": [],
        "edge": [],
        "coccoc": []
    }
    
    root_dir = os.path.dirname(os.path.abspath(__file__))
    temp_dir = os.path.join(root_dir, "scratch")
    if not os.path.exists(temp_dir):
        os.makedirs(temp_dir)
        
    for browser_name, history_path in paths.items():
        if "Chrome" in browser_name:
            key = "chrome"
        elif "Edge" in browser_name:
            key = "edge"
        else:
            key = "coccoc"
        if os.path.exists(history_path):
            temp_db = os.path.join(temp_dir, f"{key}_history.db")
            try:
                shutil.copy2(history_path, temp_db)
                conn = sqlite3.connect(temp_db)
                cursor = conn.cursor()
                
                cursor.execute("""
                    SELECT url, title, visit_count, last_visit_time 
                    FROM urls 
                    ORDER BY last_visit_time DESC 
                    LIMIT 15
                """)
                
                rows = cursor.fetchall()
                for url, title, visit_count, last_visit_time in rows:
                    try:
                        seconds = (last_visit_time / 1000000) - 11644473600
                            
                        time_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(seconds))
                    except:
                        time_str = "N/A"
                        
                    score, level, reasons, labels = analyze_url(url)
                    
                    # Log alert nếu phát hiện nguy hiểm gần đây
                    if level == "critical" and last_visit_time > (time.time() - 3600) * 1000000:
                        add_log("critical", f"Duyệt web ({browser_name}): Phát hiện đường dẫn tải độc hại: {url[:50]}...")
                    
                    result[key].append({
                        "browser": browser_name,
                        "url": url,
                        "title": title or "N/A",
                        "visit_count": visit_count,
                        "time": time_str,
                        "score": score,
                        "level": level,
                        "reasons": reasons,
                        "labels": labels
                    })
                
                conn.close()
            except Exception:
                pass
            finally:
                if os.path.exists(temp_db):
                    try:
                        os.remove(temp_db)
                    except:
                        pass
                        
    # Sắp xếp theo thời gian mới nhất
    result["chrome"].sort(key=lambda x: x['time'], reverse=True)
    result["edge"].sort(key=lambda x: x['time'], reverse=True)
    result["coccoc"].sort(key=lambda x: x['time'], reverse=True)
    return result

def scan_and_categorize(show_all=False):
    col_safe = []
    col_warning = []
    col_critical = []

    for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline', 'create_time', 'username', 'status']):
        try:
            info = proc.info
            pid = info['pid']
            name = (info['name'] or "").lower()
            exe = (info['exe'] or "").lower()
            create_time = info['create_time']

            if pid == os.getpid():
                continue

            cmdline_str = " ".join(info['cmdline'] or []).lower()
            is_our_sim = "svch0st" in name or "cmd_fake" in name or "svch0st" in cmdline_str or "cmd_fake" in cmdline_str
            
            if not show_all and not is_our_sim:
                if create_time < MONITOR_START_TIME:
                    continue

            score, level, reasons, labels = analyze_process(proc)

            status_text = "Running"
            if pid in SUSPENDED_PIDS or info['status'] == psutil.STATUS_STOPPED:
                status_text = "Suspended"

            proc_data = {
                "pid": pid,
                "name": info['name'] or "Unknown",
                "exe": info['exe'] or "N/A",
                "cmdline": cmdline_str,
                "username": info['username'] or "SYSTEM",
                "status": status_text,
                "score": score,
                "reasons": reasons,
                "labels": labels
            }

            if level == "critical":
                col_critical.append(proc_data)
            elif level == "warning":
                col_warning.append(proc_data)
            else:
                col_safe.append(proc_data)

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    col_critical.sort(key=lambda x: x['score'], reverse=True)
    col_warning.sort(key=lambda x: x['score'], reverse=True)
    
    return col_safe, col_warning, col_critical

# --- API ROUTES ---

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/processes', methods=['GET'])
def get_processes():
    show_all = request.args.get('show_all', 'false').lower() == 'true'
    col_safe, col_warning, col_critical = scan_and_categorize(show_all)
    return jsonify({
        "user_apps": col_safe,
        "malware_sims": col_critical,
        "fake_programs": col_warning
    })

@app.route('/api/browser_history', methods=['GET'])
def get_browser_history_api():
    history = get_browser_history()
    return jsonify(history)

@app.route('/api/system_stats', methods=['GET'])
def get_system_stats():
    try:
        # 1. Lấy thông số tài nguyên nhanh, thêm interval=None để tránh nghẽn hàm
        cpu = psutil.cpu_percent(interval=0.1)
        memory = psutil.virtual_memory().percent
        total_pids = len(psutil.pids())
        
        # 2. TỐI ƯU HÓA: Thay vì quét lại toàn bộ hệ thống (scan_and_categorize) gây tốn CPU sau mỗi 3 giây,
        # chúng ta tính toán điểm số nhanh dựa trên số lượng tiến trình mô phỏng độc hại đang chạy.
        suspicious_count = 0
        warning_count = 0
        critical_count = 0
        
        for proc in psutil.process_iter(['name', 'cmdline']):
            try:
                pname = (proc.info['name'] or "").lower()
                pcmd = " ".join(proc.info['cmdline'] or []).lower()
                if "svch0st" in pname or "svch0st" in pcmd:
                    critical_count += 1
                elif "cmd_fake" in pname or "cmd_fake" in pcmd:
                    warning_count += 1
            except:
                continue
                
        suspicious_count = warning_count + critical_count
        health = 100 - (warning_count * 5) - (critical_count * 20)
        health = max(0, min(100, health))
        
        # 3. Tính toán thời gian hoạt động EDR
        uptime_seconds = int(time.time() - MONITOR_START_TIME)
        if uptime_seconds < 60:
            uptime_str = f"{uptime_seconds} giây"
        elif uptime_seconds < 3600:
            uptime_str = time.strftime('%M phút %S giây', time.gmtime(uptime_seconds))
        else:
            uptime_str = time.strftime('%H giờ %M phút %S giây', time.gmtime(uptime_seconds))

        # 4. Trả về đúng tên key "health" để khớp nối với mã xử lý của JavaScript Frontend
        return jsonify({
            "cpu": f"{cpu}",
            "memory": f"{memory}",
            "total_processes": total_pids,
            "suspicious_count": suspicious_count,
            "health": f"{health}%",  
            "health_score": health,
            "uptime": uptime_str,
            "logs": SYSTEM_LOGS,
            "is_admin": is_admin()
        }), 200

    except Exception as e:
        # Cơ chế tự cứu nguy: Nếu có bất kỳ lỗi phát sinh nào, trả về dữ liệu an toàn thay vì gây sập lỗi 500
        print(f"Bảo vệ hệ thống: Lỗi phát sinh tại route system_stats: {e}")
        return jsonify({
            "cpu": "0%",
            "memory": "0%",
            "total_processes": 0,
            "suspicious_count": 0,
            "health": "100%",
            "uptime": "0 giây",
            "logs": [],
            "is_admin": False
        }), 200

@app.route('/api/process_details/<int:pid>', methods=['GET'])
def get_process_details(pid):
    try:
        proc = psutil.Process(pid)
        info = proc.as_dict(attrs=['pid', 'name', 'exe', 'cmdline', 'create_time', 'username', 'status', 'num_threads', 'cpu_percent', 'memory_percent'])
        
        parent_name = "N/A"
        parent_pid = "N/A"
        try:
            parent = proc.parent()
            if parent:
                parent_name = parent.name()
                parent_pid = parent.pid
        except:
            pass
            
        children_list = []
        try:
            for child in proc.children():
                children_list.append({"pid": child.pid, "name": child.name()})
        except:
            pass
            
        connections_list = []
        try:
            for conn in proc.connections():
                raddr_str = "N/A"
                if conn.raddr:
                    raddr_str = f"{conn.raddr.ip}:{conn.raddr.port}"
                laddr_str = f"{conn.laddr.ip}:{conn.laddr.port}"
                connections_list.append({
                    "fd": conn.fd,
                    "family": str(conn.family),
                    "type": str(conn.type),
                    "laddr": laddr_str,
                    "raddr": raddr_str,
                    "status": conn.status
                })
        except:
            pass
            
        open_files_list = []
        try:
            for f in proc.open_files():
                open_files_list.append(f.path)
        except:
            pass
            
        dlls_list = []
        try:
            for m in proc.memory_maps():
                if m.path and m.path not in dlls_list:
                    dlls_list.append(m.path)
                if len(dlls_list) >= 20:
                    break
        except:
            pass

        score, level, reasons, labels = analyze_process(proc)
        start_time_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(info['create_time']))

        details = {
            "pid": pid,
            "name": info['name'] or "Unknown",
            "exe": info['exe'] or "N/A",
            "cmdline": " ".join(info['cmdline'] or []),
            "username": info['username'] or "SYSTEM",
            "status": "Suspended" if pid in SUSPENDED_PIDS else (info['status'] or "Running"),
            "num_threads": info['num_threads'] or 0,
            "cpu": round(info['cpu_percent'] or 0.0, 2),
            "memory": round(info['memory_percent'] or 0.0, 2),
            "start_time": start_time_str,
            "parent_pid": parent_pid,
            "parent_name": parent_name,
            "children": children_list,
            "connections": connections_list,
            "open_files": open_files_list,
            "dlls": dlls_list,
            "score": score,
            "level": level,
            "reasons": reasons,
            "labels": labels
        }
        return jsonify(details)

    except psutil.NoSuchProcess:
        return jsonify({"error": f"Tiến trình có PID {pid} đã kết thúc hoặc không tồn tại."}), 404
    except psutil.AccessDenied:
        return jsonify({"error": f"Không có đủ quyền để truy cập chi tiết tiến trình {pid}."}), 403
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/kill', methods=['POST'])
def kill_process():
    pid = request.get_json().get('pid')
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        proc.terminate()
        add_log("info", f"Đã gửi lệnh dừng tiến trình {name} [PID: {pid}].")
        if pid in SUSPENDED_PIDS:
            SUSPENDED_PIDS.remove(pid)
        return jsonify({"message": f"Đã đóng tiến trình {name} ({pid}) thành công."})
    except psutil.AccessDenied:
        return jsonify({"error": f"Không có đặc quyền của Windows để diệt tiến trình {pid}. Hãy chạy EDR bằng CMD Administrator."}), 403
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/suspend', methods=['POST'])
def suspend_process():
    pid = request.get_json().get('pid')
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        proc.suspend()
        SUSPENDED_PIDS.add(pid)
        add_log("warning", f"Đã đóng băng tiến trình {name} [PID: {pid}].")
        return jsonify({"message": f"Đã tạm dừng tiến trình {name} ({pid}) thành công."})
    except psutil.AccessDenied:
        return jsonify({"error": f"Không đủ quyền đóng băng {pid}. Cần Administrator."}), 403
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/resume', methods=['POST'])
def resume_process():
    pid = request.get_json().get('pid')
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        proc.resume()
        if pid in SUSPENDED_PIDS:
            SUSPENDED_PIDS.remove(pid)
        add_log("info", f"Đã khôi phục hoạt động tiến trình {name} [PID: {pid}].")
        return jsonify({"message": f"Đã khôi phục hoạt động cho tiến trình {name} ({pid})."})
    except psutil.AccessDenied:
        return jsonify({"error": f"Không đủ quyền kích hoạt lại {pid}. Cần Administrator."}), 403
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/spawn_simulator', methods=['POST'])
def spawn_simulator():
    sim_type = request.get_json().get('type')
    root_dir = os.path.dirname(os.path.abspath(__file__))
    
    if sim_type == 'svch0st':
        script_path = os.path.join(root_dir, "svch0st.py")
        if not os.path.exists(script_path):
            return jsonify({"error": "Không tìm thấy file svch0st.py!"}), 404
        try:
            subprocess.Popen([sys.executable, script_path], creationflags=subprocess.CREATE_NEW_CONSOLE)
            add_log("critical", "MÔ PHỎNG: Tiến trình chạy ngầm svch0st.py đã được kích hoạt.")
            return jsonify({"message": "Đã chạy tiến trình giả lập svch0st.py trong cửa sổ mới!"})
        except Exception as e:
            return jsonify({"error": f"Không thể khởi chạy: {e}"}), 500
            
    elif sim_type == 'cmd_fake':
        fake_path = os.path.join(root_dir, "cmd_fake.exe")
        prepare_cmd_fake()
        if not os.path.exists(fake_path):
            return jsonify({"error": "Không tìm thấy file giả lập cmd_fake.exe!"}), 404
        try:
            subprocess.Popen([fake_path], creationflags=subprocess.CREATE_NEW_CONSOLE)
            add_log("critical", "MÔ PHỎNG: Tiến trình giả mạo cmd_fake.exe đã được kích hoạt.")
            return jsonify({"message": "Đã chạy tiến trình giả lập cmd_fake.exe trong cửa sổ mới!"})
        except Exception as e:
            return jsonify({"error": f"Không thể khởi chạy: {e}"}), 500
            
    return jsonify({"error": "Loại giả lập không hợp lệ"}), 400

if __name__ == '__main__':
    MONITOR_START_TIME = time.time()
    prepare_cmd_fake()
    
    print(f"[*] Hệ thống bắt đầu giám sát từ: {time.strftime('%H:%M:%S')}")
    print("[*] Chạy bằng quyền ADMIN: " + ("CÓ" if is_admin() else "KHÔNG (Các lệnh can thiệp hệ thống sẽ bị chặn bởi OS)"))
    
    app.run(debug=True, port=5000)