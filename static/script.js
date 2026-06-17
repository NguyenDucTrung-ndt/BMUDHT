let currentSelectedPid = null;
let currentSelectedUrlIndex = null; // Ví dụ: 'chrome_0', 'edge_1'
let showAllProcesses = false;
let allProcesses = { user_apps: [], malware_sims: [], fake_programs: [] };
let chromeHistoryList = [];
let edgeHistoryList = [];
let coccocHistoryList = []; 
let searchQuery = "";
let isAdmin = false;
let activeTab = "process"; // process, network

// Khởi chạy khi trang load
window.onload = function() {
    initApp();
};

function initApp() {
    // Sự kiện tìm kiếm tiến trình
    const searchInput = document.getElementById('search-input');
    if (searchInput) {
        searchInput.addEventListener('input', (e) => {
            searchQuery = e.target.value.toLowerCase();
            renderProcesses();
        });
    }

    // Sự kiện toggle tiến trình hệ thống
    const showAllCheckbox = document.getElementById('show-all-toggle');
    if (showAllCheckbox) {
        showAllCheckbox.addEventListener('change', (e) => {
            showAllProcesses = e.target.checked;
            fetchSystemProcesses();
        });
    }

    // Lắng nghe sự kiện chuyển đổi Tabs
    const processTab = document.getElementById('process-tab');
    const networkTab = document.getElementById('network-tab');
    if (processTab && networkTab) {
        processTab.addEventListener('shown.bs.tab', () => {
            activeTab = "process";
            document.getElementById('process-toggle-container').style.opacity = '1';
            document.getElementById('process-toggle-container').style.pointerEvents = 'auto';
            fetchSystemProcesses(); 
        });
        
        networkTab.addEventListener('shown.bs.tab', () => {
            activeTab = "network";
            document.getElementById('process-toggle-container').style.opacity = '0';
            document.getElementById('process-toggle-container').style.pointerEvents = 'none';
            
            // MẸO: Thêm dòng này để xóa chữ "Đang đọc..." cũ nếu có, kích hoạt tải mới hoàn toàn
            fetchBrowserHistory(); 
        });
    }

    // Tải dữ liệu ban đầu
    fetchSystemStats();
    fetchSystemProcesses();

    // Bật tự động làm mới định kỳ
    setInterval(fetchSystemStats, 3000); // 3 giây cập nhật stats   
    setInterval(() => {
        if (activeTab === "process") {
            fetchSystemProcesses();
        } else {
            fetchBrowserHistory();
        }
    }, 4000); // 4 giây cập nhật danh sách tùy theo Tab đang xem
}

// Lấy thông số hệ thống
function fetchSystemStats() {
    axios.get('/api/system_stats')
        .then(response => {
            const data = response.data;
            isAdmin = data.is_admin;
            
            // Hiển thị trạng thái đặc quyền quản trị
            updatePrivilegeUI(data.is_admin);

            // Cập nhật các con số Dashboard
            document.getElementById('cpu-value').innerText = data.cpu + '%';
            document.getElementById('memory-value').innerText = data.memory + '%';
            document.getElementById('total-processes').innerText = data.total_processes;
            document.getElementById('suspicious-count').innerText = data.suspicious_count;
            document.getElementById('uptime-value').innerText = data.uptime;

            // Điểm sức khỏe thiết bị
            const healthVal = document.getElementById('health-value');
            if (healthVal) {
                healthVal.innerText = data.health_score + '%';
                if (data.health_score >= 80) {
                    healthVal.style.color = 'var(--color-success)';
                } else if (data.health_score >= 50) {
                    healthVal.style.color = 'var(--color-warning)';
                } else {
                    healthVal.style.color = 'var(--color-critical)';
                }
            }

            // In log sự kiện EDR
            renderLogs(data.logs);
        })
        .catch(err => console.error("Lỗi lấy thông số EDR: ", err));
}

// Cập nhật giao diện theo quyền
function updatePrivilegeUI(admin) {
    const badge = document.getElementById('privilege-badge');
    const warningBanner = document.getElementById('privilege-warning');
    
    if (badge) {
        if (admin) {
            badge.className = "badge bg-success text-dark px-3 py-2 border border-success-subtle";
            badge.innerHTML = '<i class="fa-solid fa-unlock-keyhole me-1"></i> Administrator Elevated';
        } else {
            badge.className = "badge bg-warning text-dark px-3 py-2 border border-warning-subtle";
            badge.innerHTML = '<i class="fa-solid fa-user me-1"></i> User Access Mode (Limited)';
        }
    }

    if (warningBanner) {
        if (admin) {
            warningBanner.style.display = 'none';
        } else {
            warningBanner.style.display = 'flex';
        }
    }
}

// Đổ dữ liệu log
function renderLogs(logs) {
    const consoleBox = document.getElementById('logs-console');
    if (!consoleBox || !logs) return;

    const isScrolledToBottom = consoleBox.scrollHeight - consoleBox.clientHeight <= consoleBox.scrollTop + 20;

    consoleBox.innerHTML = '';
    logs.forEach(log => {
        let logClass = 'log-info';
        let prefix = '[INFO]';
        
        if (log.type === 'warning') {
            logClass = 'log-warning';
            prefix = '[WARN]';
        } else if (log.type === 'critical') {
            logClass = 'log-critical';
            prefix = '[ALRT]';
        }

        consoleBox.innerHTML += `
            <div class="log-line ${logClass}">
                <span class="log-timestamp">${log.time}</span>
                <span class="fw-bold">${prefix}</span> ${log.message}
            </div>
        `;
    });

    if (isScrolledToBottom) {
        consoleBox.scrollTop = consoleBox.scrollHeight;
    }
}

// Lấy danh sách tiến trình
function fetchSystemProcesses() {
    axios.get(`/api/processes?show_all=${showAllProcesses}`)
        .then(response => {
            allProcesses = response.data;
            renderProcesses();
            
            // Tự động cập nhật bảng chi tiết nếu có tiến trình đang được chọn
            if (currentSelectedPid) {
                refreshActiveDetails();
            }
        })
        .catch(err => console.error("Lỗi lấy tiến trình: ", err));
}

// Render các cột tiến trình
function renderProcesses() {
    renderColumn('col-user-apps', allProcesses.user_apps || [], 'item-safe', '<i class="fa-solid fa-check text-success me-1"></i>');
    renderColumn('col-fake-programs', allProcesses.fake_programs || [], 'item-warning', '<i class="fa-solid fa-triangle-exclamation text-warning me-1"></i>');
    renderColumn('col-malware-sims', allProcesses.malware_sims || [], 'item-critical', '<i class="fa-solid fa-biohazard text-danger me-1 animate-pulse"></i>');
}

function renderColumn(elementId, processList, itemClass, iconHtml) {
    const colElement = document.getElementById(elementId);
    if (!colElement) return;

    colElement.innerHTML = '';
    
    const filtered = processList.filter(p => {
        return p.name.toLowerCase().includes(searchQuery) || 
               p.pid.toString().includes(searchQuery) || 
               (p.exe && p.exe.toLowerCase().includes(searchQuery));
    });

    if (filtered.length === 0) {
        colElement.innerHTML = `
            <div class="empty-state">
                <i class="fa-solid fa-shield-halved"></i>
                <p>Không phát hiện</p>
            </div>`;
        return;
    }

    filtered.forEach(p => {
        let labelsHtml = '';
        if (p.labels && p.labels.length > 0) {
            p.labels.forEach(l => {
                labelsHtml += `<span class="heuristic-tag">${l}</span>`;
            });
        }

        const isSuspended = p.status === "Suspended" ? "state-suspended" : "";
        const activeClass = currentSelectedPid === p.pid ? "active-item" : "";
        const statusBadge = p.status === "Suspended" 
            ? `<span class="badge bg-secondary text-dark small ms-1">Suspended</span>` 
            : "";

        colElement.innerHTML += `
            <div class="process-item ${itemClass} ${isSuspended} ${activeClass}" onclick="selectProcess(${p.pid})">
                <div class="d-flex justify-content-between align-items-start mb-1">
                    <div class="fw-bold text-truncate" style="max-width: calc(100% - 75px);" title="${p.name}">
                        ${iconHtml} ${p.name}
                    </div>
                    <span class="threat-badge ${getThreatClass(p.score)}">Score: ${p.score}</span>
                </div>
                <div class="d-flex justify-content-between align-items-center">
                    <span class="text-muted small">PID: <strong class="text-light">${p.pid}</strong> ${statusBadge}</span>
                    <span class="text-muted small text-truncate" style="max-width: 150px;" title="${p.exe || 'N/A'}">${getBasename(p.exe)}</span>
                </div>
                ${labelsHtml ? `<div class="mt-1 d-flex flex-wrap">${labelsHtml}</div>` : ''}
            </div>
        `;
    });
}

// Lấy lịch sử trình duyệt Chrome & Edge
function fetchBrowserHistory() {
    axios.get('/api/browser_history')
        .then(response => {
            const data = response.data;
            chromeHistoryList = data.chrome || [];
            edgeHistoryList = data.edge || [];
            coccocHistoryList = data.coccoc || [];   // Thêm dòng này
            firefoxHistoryList = data.firefox || []; // Thêm dòng này
            
            renderBrowserHistory();
            
            // Cập nhật lại chi tiết URL đang inspect nếu có
            if (currentSelectedUrlIndex !== null) {
                const parts = currentSelectedUrlIndex.split('_');
                const type = parts[0];
                const idx = parseInt(parts[1]);
                
                // Cải tiến logic lấy đúng danh sách trình duyệt
                let selectedList = [];
                if (type === 'chrome') selectedList = chromeHistoryList;
                else if (type === 'edge') selectedList = edgeHistoryList;
                else if (type === 'coccoc') selectedList = coccocHistoryList;

                if (selectedList[idx]) {
                    renderUrlDetails(selectedList[idx]);
                }
            }
        })
        .catch(err => console.error("Lỗi lấy lịch sử trình duyệt: ", err));
}

// Render lịch sử trình duyệt ra hai bảng riêng biệt
function renderBrowserHistory() {
    // 1. Google Chrome Table rendering
    const chromeBody = document.getElementById('chrome-history-rows');
    if (chromeBody) {
        chromeBody.innerHTML = '';
        if (chromeHistoryList.length === 0) {
            chromeBody.innerHTML = `
                <tr>
                    <td colspan="3" class="text-center py-4 text-muted">
                        <i class="fa-solid fa-info-circle me-1"></i> Không có lịch sử Chrome.
                    </td>
                </tr>`;
        } else {
            chromeHistoryList.forEach((item, index) => {
                let safetyBadge = `<span class="badge bg-success text-dark">An toàn</span>`;
                if (item.level === 'critical') {
                    safetyBadge = `<span class="badge bg-danger animate-pulse">Nguy hiểm</span>`;
                } else if (item.level === 'warning') {
                    safetyBadge = `<span class="badge bg-warning text-dark">Cảnh báo</span>`;
                }

                const key = `chrome_${index}`;
                const activeRow = currentSelectedUrlIndex === key ? 'table-active' : '';
                const displayTime = item.time.split(' ')[1] || item.time;

                chromeBody.innerHTML += `
                    <tr class="${activeRow}" style="cursor: pointer;" onclick="selectUrl('${key}')">
                        <td class="text-muted small">${displayTime}</td>
                        <td>
                            <div class="fw-bold text-light text-truncate" style="max-width: 220px;" title="${item.title}">${item.title}</div>
                            <div class="text-muted small text-truncate" style="max-width: 220px;" title="${item.url}">${item.url}</div>
                        </td>
                        <td class="text-end">${safetyBadge}</td>
                    </tr>
                `;
            });
        }
    }

    // 2. Microsoft Edge Table rendering
    const edgeBody = document.getElementById('edge-history-rows');
    if (edgeBody) {
        edgeBody.innerHTML = '';
        if (edgeHistoryList.length === 0) {
            edgeBody.innerHTML = `
                <tr>
                    <td colspan="3" class="text-center py-4 text-muted">
                        <i class="fa-solid fa-info-circle me-1"></i> Không có lịch sử Edge.
                    </td>
                </tr>`;
        } else {
            edgeHistoryList.forEach((item, index) => {
                let safetyBadge = `<span class="badge bg-success text-dark">An toàn</span>`;
                if (item.level === 'critical') {
                    safetyBadge = `<span class="badge bg-danger animate-pulse">Nguy hiểm</span>`;
                } else if (item.level === 'warning') {
                    safetyBadge = `<span class="badge bg-warning text-dark">Cảnh báo</span>`;
                }

                const key = `edge_${index}`;
                const activeRow = currentSelectedUrlIndex === key ? 'table-active' : '';
                const displayTime = item.time.split(' ')[1] || item.time;

                edgeBody.innerHTML += `
                    <tr class="${activeRow}" style="cursor: pointer;" onclick="selectUrl('${key}')">
                        <td class="text-muted small">${displayTime}</td>
                        <td>
                            <div class="fw-bold text-light text-truncate" style="max-width: 220px;" title="${item.title}">${item.title}</div>
                            <div class="text-muted small text-truncate" style="max-width: 220px;" title="${item.url}">${item.url}</div>
                        </td>
                        <td class="text-end">${safetyBadge}</td>
                    </tr>
                `;
            });
        }
    }
    // === 3. Cốc Cốc Table (Bổ sung mới) ===
    const coccocBody = document.getElementById('coccoc-history-rows');
    if (coccocBody) {
        coccocBody.innerHTML = '';
        if (coccocHistoryList.length === 0) {
            coccocBody.innerHTML = `<tr><td colspan="3" class="text-center py-4 text-muted"><i class="fa-solid fa-info-circle me-1"></i> Không có lịch sử Cốc Cốc.</td></tr>`;
        } else {
            coccocHistoryList.forEach((item, index) => {
                let safetyBadge = getSafetyBadge(item.level);
                const key = `coccoc_${index}`;
                const activeRow = currentSelectedUrlIndex === key ? 'table-active' : '';
                const displayTime = item.time.split(' ')[1] || item.time;

                coccocBody.innerHTML += `
                    <tr class="${activeRow}" style="cursor: pointer;" onclick="selectUrl('${key}')">
                        <td class="text-muted small">${displayTime}</td>
                        <td>
                            <div class="fw-bold text-light text-truncate" style="max-width: 220px;" title="${item.title}">${item.title}</div>
                            <div class="text-muted small text-truncate" style="max-width: 220px;" title="${item.url}">${item.url}</div>
                        </td>
                        <td class="text-end">${safetyBadge}</td>
                    </tr>`;
            });
        }
    }
}
function getSafetyBadge(level) {
    if (level === 'critical') return `<span class="badge bg-danger animate-pulse">Nguy hiểm</span>`;
    if (level === 'warning') return `<span class="badge bg-warning text-dark">Cảnh báo</span>`;
    return `<span class="badge bg-success text-dark">An toàn</span>`;
}
function getThreatClass(score) {
    if (score >= 70) return 'critical';
    if (score >= 40) return 'warning';
    return 'safe';
}

function getBasename(path) {
    if (!path || path === "N/A") return "N/A";
    return path.split('\\').pop().split('/').pop();
}

// Chọn tiến trình
function selectProcess(pid) {
    currentSelectedPid = pid;
    currentSelectedUrlIndex = null; // Hủy chọn URL
    
    // Đồng bộ class active ngay lập tức trên UI trước khi API trả về
    const procItems = document.querySelectorAll('.process-item');
    procItems.forEach(item => item.classList.remove('active-item'));
    
    // Tìm phần tử vừa click để gán class active tạm thời
    renderProcesses(); 

    refreshActiveDetails();
}

// Chọn URL
function selectUrl(key) {
    currentSelectedUrlIndex = key;
    currentSelectedPid = null; // Hủy chọn tiến trình
    
    // Bỏ active của các process-item
    const procItems = document.querySelectorAll('.process-item');
    procItems.forEach(item => item.classList.remove('active-item'));

    // Render lại lịch sử duyệt web để cập nhật dòng active
    renderBrowserHistory();

    const parts = key.split('_');
    const type = parts[0];
    const idx = parseInt(parts[1]);
    let list = [];
    if (type === 'chrome') list = chromeHistoryList;
    else if (type === 'edge') list = edgeHistoryList;
    else if (type === 'coccoc') list = coccocHistoryList;
    renderUrlDetails(list[idx]);
}

// Làm mới chi tiết tiến trình đang chọn
function refreshActiveDetails() {
    if (!currentSelectedPid) return;
    
    axios.get(`/api/process_details/${currentSelectedPid}`)
        .then(response => {
            renderDetails(response.data);
        })
        .catch(err => {
            if (err.response && err.response.status === 404) {
                document.getElementById('inspect-panel').innerHTML = `
                    <div class="empty-state py-5">
                        <i class="fa-solid fa-ghost"></i>
                        <h5 class="text-warning">Tiến trình đã dừng</h5>
                        <p class="text-muted">Tiến trình PID ${currentSelectedPid} đã dừng hoạt động hoặc bị Kill.</p>
                    </div>`;
                currentSelectedPid = null;
            }
        });
}

// Hiển thị chi tiết tiến trình
function renderDetails(p) {
    const container = document.getElementById('inspect-panel');
    if (!container) return;

    let controlButtonsHtml = `
        <div class="d-flex gap-2 justify-content-end mb-3">
            ${p.status === 'Suspended' ? 
                `<button class="btn btn-sm cyber-btn cyber-btn-success flex-grow-1" onclick="executeResume(${p.pid})">
                    <i class="fa-solid fa-play me-1"></i> Khôi Phục (Resume)
                 </button>` : 
                `<button class="btn btn-sm cyber-btn cyber-btn-warning flex-grow-1" onclick="executeSuspend(${p.pid})">
                    <i class="fa-solid fa-pause me-1"></i> Đóng Băng (Suspend)
                 </button>`
            }
            <button class="btn btn-sm cyber-btn cyber-btn-danger flex-grow-1" onclick="executeKill(${p.pid})">
                <i class="fa-solid fa-skull-crossbones me-1"></i> Tiêu Diệt (Kill)
            </button>
        </div>
    `;

    let reasonsHtml = '';
    if (p.reasons && p.reasons.length > 0) {
        reasonsHtml = '<ul class="text-danger ps-3 small">';
        p.reasons.forEach(r => {
            reasonsHtml += `<li class="mb-1">${r}</li>`;
        });
        reasonsHtml += '</ul>';
    } else {
        reasonsHtml = '<p class="text-success small ms-2"><i class="fa-solid fa-shield me-1"></i> Tiến trình chưa phát hiện bất thường.</p>';
    }

    let netHtml = '<p class="text-muted small ms-2">Không mở cổng/kết nối mạng hoạt động.</p>';
    if (p.connections && p.connections.length > 0) {
        netHtml = '';
        p.connections.forEach(c => {
            const netIcon = c.type && c.type.includes('SOCK_STREAM') ? '🌐 TCP' : '📡 UDP';
            netHtml += `
                <div class="mono-list-item d-flex justify-content-between">
                    <span>${netIcon} | ${c.laddr || 'N/A'}</span>
                    <span class="text-info">${c.raddr || 'N/A'} (${c.status || 'UNKNOWN'})</span>
                </div>`;
        });
    }

    let filesHtml = '<p class="text-muted small ms-2">Không mở file cụ thể.</p>';
    if (p.open_files && p.open_files.length > 0) {
        filesHtml = '';
        p.open_files.forEach(f => {
            filesHtml += `<div class="mono-list-item" title="${f}">${f}</div>`;
        });
    }

    let dllHtml = '<p class="text-muted small ms-2">Không nạp DLL nào.</p>';
    if (p.dlls && p.dlls.length > 0) {
        dllHtml = '';
        p.dlls.forEach(dll => {
            dllHtml += `<div class="mono-list-item" title="${dll}">${dll}</div>`;
        });
    }

    let childrenHtml = '<p class="text-muted small ms-2">Không có tiến trình con.</p>';
    if (p.children && p.children.length > 0) {
        childrenHtml = '';
        p.children.forEach(child => {
            childrenHtml += `
                <div class="mono-list-item d-flex justify-content-between" style="cursor: pointer;" onclick="selectProcess(${child.pid})">
                    <span>${child.name}</span>
                    <span class="text-muted">PID: ${child.pid}</span>
                </div>`;
        });
    }

    container.innerHTML = `
        <div class="drawer-container">
            <div class="drawer-header">
                <h5 class="m-0 fw-bold text-truncate" style="max-width: 70%;" title="${p.name}">
                    <i class="fa-solid fa-circle-info me-2 text-info"></i>${p.name}
                </h5>
                <span class="threat-badge ${getThreatClass(p.score)}">Threat: ${p.score}/100</span>
            </div>
            
            <div class="drawer-body">
                ${controlButtonsHtml}
                
                <div class="detail-section-title">THÔNG TIN TIẾN TRÌNH</div>
                <table class="details-table">
                    <tr>
                        <td>Mã tiến trình (PID)</td>
                        <td class="fw-bold text-info">${p.pid}</td>
                    </tr>
                    <tr>
                        <td>Chủ sở hữu (User)</td>
                        <td>${p.username || 'N/A'}</td>
                    </tr>
                    <tr>
                        <td>Trạng thái</td>
                        <td>
                            <span class="badge ${p.status === "Suspended" ? "bg-warning text-dark" : "bg-success"}">
                                ${p.status}
                            </span>
                        </td>
                    </tr>
                    <tr>
                        <td>Khởi chạy lúc</td>
                        <td>${p.start_time || 'N/A'}</td>
                    </tr>
                    <tr>
                        <td>Đường dẫn chạy (.exe)</td>
                        <td class="text-muted small">${p.exe || 'N/A'}</td>
                    </tr>
                    <tr>
                        <td>Lệnh thực thi</td>
                        <td class="text-muted small">${p.cmdline || 'N/A'}</td>
                    </tr>
                    <tr>
                        <td>Tiến trình cha</td>
                        <td>
                            ${p.parent_pid && p.parent_pid !== 'N/A' ? 
                                `<span class="link-info text-decoration-none" style="cursor:pointer;" onclick="selectProcess(${p.parent_pid})">
                                    ${p.parent_name || 'Unknown'} (PID: ${p.parent_pid})
                                 </span>` : 'N/A'
                            }
                        </td>
                    </tr>
                </table>

                <div class="detail-section-title">PHÂN TÍCH TIẾN TRÌNH (HEURISTICS)</div>
                <div class="mb-3">${reasonsHtml}</div>

                <div class="detail-section-title">KẾT NỐI MẠNG HOẠT ĐỘNG (${p.connections ? p.connections.length : 0})</div>
                <div class="mb-3" style="max-height: 120px; overflow-y: auto;">${netHtml}</div>

                <div class="detail-section-title">TIẾN TRÌNH CON (${p.children ? p.children.length : 0})</div>
                <div class="mb-3" style="max-height: 120px; overflow-y: auto;">${childrenHtml}</div>

                <div class="detail-section-title">TẬP TIN ĐANG MỞ (${p.open_files ? p.open_files.length : 0})</div>
                <div class="mb-3" style="max-height: 120px; overflow-y: auto;">${filesHtml}</div>

                <div class="detail-section-title">DLLs ĐANG NẠP (${p.dlls ? p.dlls.length : 0})</div>
                <div class="mb-3" style="max-height: 120px; overflow-y: auto;">${dllHtml}</div>
            </div>
        </div>
    `;
}

// Hiển thị chi tiết URL duyệt web
function renderUrlDetails(u) {
    const container = document.getElementById('inspect-panel');
    if (!container) return;

    if (!u) {
        container.innerHTML = `
            <div class="empty-state py-5 text-center">
                <i class="fa-solid fa-ghost fs-1 text-muted mb-2"></i>
                <p>Không có dữ liệu liên kết</p>
            </div>`;
        return;
    }

    let reasonsHtml = '';
    if (u.reasons && u.reasons.length > 0) {
        reasonsHtml = '<ul class="text-danger ps-3 small">';
        u.reasons.forEach(r => {
            reasonsHtml += `<li class="mb-1">${r}</li>`;
        });
        reasonsHtml += '</ul>';
    } else {
        reasonsHtml = '<p class="text-success small ms-2"><i class="fa-solid fa-check-double me-1"></i> Tên miền và đường dẫn có độ tin cậy bình thường.</p>';
    }

    container.innerHTML = `
        <div class="drawer-container">
            <div class="drawer-header">
                <h5 class="m-0 fw-bold text-truncate" style="max-width: 70%;" title="${u.title}">
                    <i class="fa-solid fa-globe me-2 text-info"></i>Phân Tích URL
                </h5>
                <span class="threat-badge ${getThreatClass(u.score)}">Threat: ${u.score}/100</span>
            </div>
            
            <div class="drawer-body">
                <div class="d-flex gap-2 justify-content-end mb-3">
                    <a href="${u.url}" target="_blank" class="btn btn-sm cyber-btn cyber-btn-primary flex-grow-1 text-center py-2 text-decoration-none">
                        <i class="fa-solid fa-external-link me-1"></i> Truy Cập Thử (Open Link)
                    </a>
                </div>
                
                <div class="detail-section-title">THÔNG TIN TRUY CẬP</div>
                <table class="details-table">
                    <tr>
                        <td>Trình duyệt</td>
                        <td class="fw-bold">${u.browser || 'N/A'}</td>
                    </tr>
                    <tr>
                        <td>Thời điểm</td>
                        <td>${u.time || 'N/A'}</td>
                    </tr>
                    <tr>
                        <td>Số lần truy cập</td>
                        <td>${u.visit_count || 0} lần</td>
                    </tr>
                    <tr>
                        <td>Tiêu đề trang</td>
                        <td class="text-light fw-bold">${u.title || 'Untitled'}</td>
                    </tr>
                    <tr>
                        <td>Đường dẫn URL</td>
                        <td class="text-muted small" style="word-break: break-all;">
                            <a href="${u.url}" target="_blank" class="text-info">${u.url}</a>
                        </td>
                    </tr>
                </table>

                <div class="detail-section-title">PHÂN TÍCH ĐƯỜNG DẪN (URL HEURISTICS)</div>
                <div class="mb-3">${reasonsHtml}</div>
                
                <div class="alert alert-dark p-3 small text-muted" style="border: 1px solid var(--glass-border); border-radius: 8px;">
                    <i class="fa-solid fa-info-circle me-1 text-info"></i> Hệ thống EDR tự động quét lịch sử và các gói DNS cục bộ để phát hiện hành vi người dùng vô tình truy cập các đường dẫn lừa đảo, máy chủ điều khiển C2 của mã độc hoặc tải các tệp kịch bản độc hại (.bat, .ps1) về máy.
                </div>
            </div>
        </div>
    `;
}

// Hành động diệt/đóng băng tiến trình
function executeKill(pid) {
    if (confirm(`⚠️ CẢNH BÁO: Xác nhận DỪNG tiến trình có mã PID: ${pid}?`)) {
        axios.post('/api/kill', { pid: pid })
            .then(res => {
                alert(res.data.message);
                currentSelectedPid = null; // Reset panel inspect vì tiến trình đã chết
                document.getElementById('inspect-panel').innerHTML = `
                    <div class="empty-state py-5 text-center">
                        <i class="fa-solid fa-terminal mb-2"></i>
                        <p>Chọn một tiến trình hoặc URL mạng để phân tích dữ liệu chuyên sâu</p>
                    </div>`;
                fetchSystemProcesses();
            })
            .catch(error => {
                alert("Thất bại: " + (error.response?.data?.error || error.message));
            });
    }
}

function executeSuspend(pid) {
    if (confirm(`Đóng băng tiến trình PID: ${pid}? Mọi luồng xử lý của tiến trình này sẽ tạm thời bị ngắt.`)) {
        axios.post('/api/suspend', { pid: pid })
            .then(res => {
                alert(res.data.message);
                fetchSystemProcesses();
            })
            .catch(error => {
                alert("Thất bại: " + (error.response?.data?.error || error.message));
            });
    }
}

function executeResume(pid) {
    axios.post('/api/resume', { pid: pid })
        .then(res => {
            alert(res.data.message);
            fetchSystemProcesses();
        })
        .catch(error => {
            alert("Thất bại: " + (error.response?.data?.error || error.message));
        });
}