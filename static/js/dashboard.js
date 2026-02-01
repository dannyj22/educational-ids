/**
 * Educational IDS - Dashboard JavaScript
 * Handles API communication, chart updates, and UI interactions
 */

// ============================================================================
// Configuration
// ============================================================================

const CONFIG = {
    pollInterval: 1000,  // ms between API polls
    maxChartPoints: 30,  // Max data points on traffic chart
};

// ============================================================================
// State
// ============================================================================

let trafficChart = null;
let protocolChart = null;
let lastAlertId = 0;
let pollTimer = null;
let isCapturing = false;

// ============================================================================
// Initialization
// ============================================================================

document.addEventListener('DOMContentLoaded', () => {
    initCharts();
    startPolling();
});

function initCharts() {
    // Traffic Line Chart
    const trafficCtx = document.getElementById('traffic-chart').getContext('2d');
    trafficChart = new Chart(trafficCtx, {
        type: 'line',
        data: {
            labels: [],
            datasets: [{
                label: 'Packets/sec',
                data: [],
                borderColor: '#06b6d4',
                backgroundColor: 'rgba(6, 182, 212, 0.1)',
                fill: true,
                tension: 0.4,
                pointRadius: 0,
                pointHoverRadius: 4,
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: {
                    display: false,
                },
                y: {
                    beginAtZero: true,
                    grid: {
                        color: 'rgba(255, 255, 255, 0.05)',
                    },
                    ticks: {
                        color: '#64748b',
                    }
                }
            },
            plugins: {
                legend: {
                    display: false,
                }
            },
            animation: {
                duration: 300,
            }
        }
    });

    // Protocol Doughnut Chart
    const protocolCtx = document.getElementById('protocol-chart').getContext('2d');
    protocolChart = new Chart(protocolCtx, {
        type: 'doughnut',
        data: {
            labels: ['TCP', 'UDP', 'ICMP', 'Other'],
            datasets: [{
                data: [0, 0, 0, 0],
                backgroundColor: [
                    'rgba(6, 182, 212, 0.8)',
                    'rgba(139, 92, 246, 0.8)',
                    'rgba(16, 185, 129, 0.8)',
                    'rgba(148, 163, 184, 0.8)',
                ],
                borderColor: 'rgba(0, 0, 0, 0.3)',
                borderWidth: 2,
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        color: '#94a3b8',
                        padding: 15,
                    }
                }
            },
            cutout: '60%',
        }
    });
}

// ============================================================================
// API Communication
// ============================================================================

async function fetchStats() {
    try {
        const response = await fetch('/api/stats');
        const data = await response.json();
        updateStatsUI(data);
        updateCharts(data);
    } catch (error) {
        console.error('Error fetching stats:', error);
    }
}

async function fetchAlerts() {
    try {
        const response = await fetch(`/api/alerts?since=${lastAlertId}`);
        const data = await response.json();
        if (data.alerts && data.alerts.length > 0) {
            updateAlertsUI(data.alerts);
            lastAlertId = Math.max(...data.alerts.map(a => a.id));
        }
    } catch (error) {
        console.error('Error fetching alerts:', error);
    }
}

async function fetchPackets() {
    try {
        const response = await fetch('/api/packets?count=15');
        const data = await response.json();
        updatePacketsUI(data.packets);
    } catch (error) {
        console.error('Error fetching packets:', error);
    }
}

// ============================================================================
// Control Actions
// ============================================================================

async function startCapture(mode) {
    try {
        const response = await fetch('/api/control/start', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ mode })
        });
        const data = await response.json();
        
        if (data.success) {
            isCapturing = true;
            updateCaptureUI(true, mode);
        } else {
            alert(data.message || 'Failed to start capture');
        }
    } catch (error) {
        console.error('Error starting capture:', error);
        alert('Error starting capture');
    }
}

async function stopCapture() {
    try {
        await fetch('/api/control/stop', { method: 'POST' });
        isCapturing = false;
        updateCaptureUI(false);
    } catch (error) {
        console.error('Error stopping capture:', error);
    }
}

async function resetStats() {
    try {
        await fetch('/api/control/reset', { method: 'POST' });
        lastAlertId = 0;
        
        // Clear UI
        document.getElementById('alerts-list').innerHTML = 
            '<div class="no-data">No alerts detected. Start capture or simulate an attack.</div>';
        document.getElementById('packets-tbody').innerHTML = 
            '<tr><td colspan="4" class="no-data">Waiting for packets...</td></tr>';
        
        // Reset charts
        trafficChart.data.labels = [];
        trafficChart.data.datasets[0].data = [];
        trafficChart.update();
        
        protocolChart.data.datasets[0].data = [0, 0, 0, 0];
        protocolChart.update();
        
        // Reset stats
        document.getElementById('stat-packets').textContent = '0';
        document.getElementById('stat-bytes').textContent = '0 B';
        document.getElementById('stat-pps').textContent = '0';
        document.getElementById('stat-alerts').textContent = '0';
        
    } catch (error) {
        console.error('Error resetting stats:', error);
    }
}

async function simulateAttack(attackType) {
    try {
        const response = await fetch(`/api/simulate/${attackType}`, { method: 'POST' });
        const data = await response.json();
        console.log(data.message);
    } catch (error) {
        console.error('Error simulating attack:', error);
    }
}

// ============================================================================
// UI Updates
// ============================================================================

function updateStatsUI(data) {
    document.getElementById('stat-packets').textContent = formatNumber(data.packet_count);
    document.getElementById('stat-bytes').textContent = formatBytes(data.byte_count);
    
    // Calculate current PPS from history
    const history = data.traffic_history;
    if (history && history.length > 0) {
        const lastPps = history[history.length - 1].pps;
        document.getElementById('stat-pps').textContent = lastPps.toFixed(1);
    }
    
    // Update capture status
    if (data.is_capturing !== isCapturing) {
        isCapturing = data.is_capturing;
        updateCaptureUI(isCapturing, data.capture_mode);
    }
}

function updateCharts(data) {
    // Update traffic chart
    const history = data.traffic_history || [];
    const labels = history.map((_, i) => i);
    const ppsData = history.map(h => h.pps);
    
    trafficChart.data.labels = labels;
    trafficChart.data.datasets[0].data = ppsData;
    trafficChart.update('none');
    
    // Update protocol chart
    const protocols = data.protocol_counts || {};
    protocolChart.data.datasets[0].data = [
        protocols.TCP || 0,
        protocols.UDP || 0,
        protocols.ICMP || 0,
        protocols.Other || 0
    ];
    protocolChart.update('none');
}

function updateAlertsUI(newAlerts) {
    const alertsList = document.getElementById('alerts-list');
    
    // Remove "no data" message if present
    const noData = alertsList.querySelector('.no-data');
    if (noData) {
        noData.remove();
    }
    
    // Add new alerts at the top
    newAlerts.reverse().forEach(alert => {
        const alertEl = createAlertElement(alert);
        alertsList.prepend(alertEl);
    });
    
    // Update alert count
    const alertCount = alertsList.querySelectorAll('.alert-item').length;
    document.getElementById('stat-alerts').textContent = alertCount;
}

function createAlertElement(alert) {
    const div = document.createElement('div');
    div.className = `alert-item severity-${alert.severity.toLowerCase()}`;
    div.onclick = () => showEduModal(alert);
    
    const timeStr = new Date(alert.timestamp * 1000).toLocaleTimeString();
    
    div.innerHTML = `
        <div class="alert-header">
            <span class="alert-name">${alert.name}</span>
            <span class="alert-time">${timeStr}</span>
        </div>
        <div class="alert-details">${alert.details}</div>
        <div class="alert-hint">Click for educational info →</div>
    `;
    
    return div;
}

function updatePacketsUI(packets) {
    const tbody = document.getElementById('packets-tbody');
    
    if (!packets || packets.length === 0) {
        return;
    }
    
    // Clear existing rows
    tbody.innerHTML = '';
    
    // Add packets (most recent first)
    packets.reverse().forEach(pkt => {
        const tr = document.createElement('tr');
        const proto = pkt.protocol || 'Other';
        const protoClass = `protocol-${proto.toLowerCase()}`;
        
        let src = pkt.src_ip || '?';
        let dst = pkt.dst_ip || '?';
        
        if (pkt.src_port) src += `:${pkt.src_port}`;
        if (pkt.dst_port) dst += `:${pkt.dst_port}`;
        
        tr.innerHTML = `
            <td><span class="protocol-badge ${protoClass}">${proto}</span></td>
            <td>${src}</td>
            <td>${dst}</td>
            <td>${formatBytes(pkt.size)}</td>
        `;
        
        tbody.appendChild(tr);
    });
}

function updateCaptureUI(capturing, mode = 'simulation') {
    const indicator = document.getElementById('status-indicator');
    const statusText = indicator.querySelector('.status-text');
    const btnStartSim = document.getElementById('btn-start-sim');
    const btnStartLive = document.getElementById('btn-start-live');
    const btnStop = document.getElementById('btn-stop');
    
    if (capturing) {
        indicator.classList.add('active');
        statusText.textContent = mode === 'live' ? 'Live Capture' : 'Simulating';
        btnStartSim.disabled = true;
        btnStartLive.disabled = true;
        btnStop.disabled = false;
    } else {
        indicator.classList.remove('active');
        statusText.textContent = 'Idle';
        btnStartSim.disabled = false;
        btnStartLive.disabled = false;
        btnStop.disabled = true;
    }
}

// ============================================================================
// Educational Modal
// ============================================================================

function showEduModal(alert) {
    const modal = document.getElementById('edu-modal');
    
    document.getElementById('edu-title').textContent = alert.name;
    
    const severityEl = document.getElementById('edu-severity');
    severityEl.textContent = `Severity: ${alert.severity}`;
    severityEl.className = `edu-severity ${alert.severity.toLowerCase()}`;
    
    document.getElementById('edu-description').textContent = alert.description || 'N/A';
    document.getElementById('edu-explanation').textContent = alert.explanation || 'N/A';
    document.getElementById('edu-mitigation').textContent = alert.mitigation || 'N/A';
    document.getElementById('edu-details').textContent = alert.details || 'N/A';
    
    modal.classList.add('active');
}

function closeEduModal() {
    document.getElementById('edu-modal').classList.remove('active');
}

// Close modal on outside click
document.getElementById('edu-modal')?.addEventListener('click', (e) => {
    if (e.target.id === 'edu-modal') {
        closeEduModal();
    }
});

// ============================================================================
// Polling
// ============================================================================

function startPolling() {
    pollTimer = setInterval(() => {
        fetchStats();
        fetchAlerts();
        fetchPackets();
    }, CONFIG.pollInterval);
    
    // Initial fetch
    fetchStats();
    fetchAlerts();
    fetchPackets();
}

function stopPolling() {
    if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
    }
}

// ============================================================================
// Utilities
// ============================================================================

function formatNumber(num) {
    if (num >= 1000000) return (num / 1000000).toFixed(1) + 'M';
    if (num >= 1000) return (num / 1000).toFixed(1) + 'K';
    return num.toString();
}

function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}
