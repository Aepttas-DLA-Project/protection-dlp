import React, { useState, useEffect } from 'react';
import './App.css';
import {
  Shield,
  LayoutDashboard,
  Monitor,
  BrainCircuit,
  Mail,
  Usb,
  Cloud,
  Smartphone,
  Database,
  ScanSearch,
  GitBranch,
  FileKey,
  ShieldCheck,
  LockKeyhole,
  AlertTriangle,
  Users,
  Activity,
  Network,
  Settings,
  Search,
  HelpCircle,
  Bell,
  Bot,
  RefreshCw,
  Send,
  Upload,
  CheckCircle2,
  XCircle,
  FileText,
  AlertOctagon,
  Cpu,
  Play,
  Check,
  Eye,
  Sliders
} from 'lucide-react';
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Title,
  Tooltip,
  Legend,
  ArcElement,
  Filler
} from 'chart.js';
import { Line, Doughnut } from 'react-chartjs-2';

ChartJS.register(
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Title,
  Tooltip,
  Legend,
  ArcElement,
  Filler
);

const API_BASE_DEFAULT = 'http://127.0.0.1:8000/api/v1';
const API_KEY_DEFAULT = 'aepttas-shield-secret-internship-key';

function App() {
  const [activeView, setActiveView] = useState('dashboard');
  const [moduleName, setModuleName] = useState('Dashboard');
  const [apiBase, setApiBase] = useState(API_BASE_DEFAULT);
  const [apiKey, setApiKey] = useState(API_KEY_DEFAULT);

  // Core Data States from Backend
  const [events, setEvents] = useState([]);
  const [stats, setStats] = useState(null);
  const [health, setHealth] = useState('loading');
  const [policies, setPolicies] = useState([]);
  const [userRiskScores, setUserRiskScores] = useState([]);
  const [searchQuery, setSearchQuery] = useState('');

  // Selected Item Drawer / Modal state
  const [selectedIncident, setSelectedIncident] = useState(null);

  // Interactive Tool States
  // 1. GenAI Guard
  const [genaiPrompt, setGenaiPrompt] = useState('Can you write a summary for customer John Smith (SSN 987-65-4321) and CC 4532-1234-5678-9012?');
  const [genaiDest, setGenaiDest] = useState('ChatGPT');
  const [genaiApp, setGenaiApp] = useState('Google Chrome');
  const [genaiResult, setGenaiResult] = useState(null);
  const [genaiLoading, setGenaiLoading] = useState(false);

  // 2. Email DLP
  const [emailSender, setEmailSender] = useState('alice@aepttas.com');
  const [emailRecipients, setEmailRecipients] = useState('external.contractor@gmail.com');
  const [emailSubject, setEmailSubject] = useState('Project AepttasShield Financial Forecast');
  const [emailBody, setEmailBody] = useState('Attached is the Q4 confidential budget. Please do not share.');
  const [emailAttachment, setEmailAttachment] = useState('CONFIDENTIAL REPORT: Employee SSN 987-65-4321, Credit Card 4532-1234-5678-9012');
  const [emailResult, setEmailResult] = useState(null);
  const [emailLoading, setEmailLoading] = useState(false);

  // 3. Cloud / CASB
  const [cloudUrl, setCloudUrl] = useState('https://untrusted-file-sharing.io/upload');
  const [cloudFileName, setCloudFileName] = useState('customer_export.csv');
  const [cloudText, setCloudText] = useState('Customer ID, Name, SSN, CreditCard\n101, John Doe, 987-65-4321, 4532-1234-5678-9012');
  const [cloudResult, setCloudResult] = useState(null);
  const [cloudLoading, setCloudLoading] = useState(false);

  // 4. Mobile DLP
  const [mobileDeviceId, setMobileDeviceId] = useState('pixel-7-corporate-01');
  const [mobileEventType, setMobileEventType] = useState('CLIPBOARD');
  const [mobileSourceApp, setMobileSourceApp] = useState('CorpMail');
  const [mobileDestApp, setMobileDestApp] = useState('PersonalWhatsApp');
  const [mobileText, setMobileText] = useState('Secret API Key: sk_live_998877665544332211');
  const [mobileResult, setMobileResult] = useState(null);
  const [mobileLoading, setMobileLoading] = useState(false);

  // 5. Data Discovery
  const [discHost, setDiscHost] = useState('FIN-STATION-04');
  const [discPath, setDiscPath] = useState('C:\\Finance\\Q4_Payroll_Raw.xlsx');
  const [discText, setDiscText] = useState('Employee Salaries: ABA Routing 021000021, Account 99887766, SSN 987-65-4321');
  const [discResult, setDiscResult] = useState(null);
  const [discLoading, setDiscLoading] = useState(false);

  // 6. OCR Processor
  const [ocrUserId, setOcrUserId] = useState('analyst@aepttas.com');
  const [ocrImageName, setOcrImageName] = useState('passport_scan.png');
  const [ocrSimText, setOcrSimText] = useState('CONFIDENTIAL PASSPORT DATA: SSN 987-65-4321, CC 4532-1234-5678-9012');
  const [ocrResult, setOcrResult] = useState(null);
  const [ocrLoading, setOcrLoading] = useState(false);

  // 7. EDM CSV Upload
  const [edmCsvText, setEdmCsvText] = useState("ssn,credit_card,employee_id\n987-65-4321,4532-1234-5678-9012,EMP-9988\n123-45-6789,5500-0000-1111-2222,EMP-7711");
  const [edmResult, setEdmResult] = useState(null);
  const [edmLoading, setEdmLoading] = useState(false);

  // Master Data Fetching Function
  const fetchData = async () => {
    try {
      // 1. Health check
      const hRes = await fetch('http://127.0.0.1:8000/health');
      if (hRes.ok) {
        setHealth('healthy');
      } else {
        setHealth('error');
      }

      const headers = { 'X-API-Key': apiKey };

      // 2. Events
      const eRes = await fetch(`${apiBase}/events`, { headers });
      if (eRes.ok) {
        const data = await eRes.json();
        setEvents(data);
      }

      // 3. Stats
      const sRes = await fetch(`${apiBase}/stats`, { headers });
      if (sRes.ok) {
        const data = await sRes.json();
        setStats(data);
      }

      // 4. Policies Sync
      const pRes = await fetch(`${apiBase}/policies/sync`, { headers });
      if (pRes.ok) {
        const data = await pRes.json();
        setPolicies(data.rules || []);
      }

      // 5. UEBA Risk Scores
      const uRes = await fetch(`${apiBase}/ueba/risk_scores`, { headers });
      if (uRes.ok) {
        const data = await uRes.json();
        setUserRiskScores(data.risk_scores || []);
      }
    } catch (err) {
      console.error('API Fetch Error:', err);
      setHealth('error');
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 4000);
    return () => clearInterval(interval);
  }, [apiBase, apiKey]);

  const handleNavClick = (view, name = 'Dashboard') => {
    setActiveView(view);
    setModuleName(name);
  };

  // Filter events based on search
  const filteredEvents = events.filter(e => {
    if (!searchQuery) return true;
    const q = searchQuery.toLowerCase();
    return (
      (e.event_type && e.event_type.toLowerCase().includes(q)) ||
      (e.hostname && e.hostname.toLowerCase().includes(q)) ||
      (e.process_name && e.process_name.toLowerCase().includes(q)) ||
      (e.severity && e.severity.toLowerCase().includes(q)) ||
      (e.source_path && e.source_path.toLowerCase().includes(q))
    );
  });

  // Calculate activity chart data from timestamps
  const calculateActivityData = () => {
    const bins = [0, 0, 0, 0, 0, 0, 0];
    events.forEach(evt => {
      const d = new Date(evt.timestamp);
      const h = d.getHours();
      const bin = Math.min(6, Math.floor(h / 4));
      bins[bin]++;
    });
    return bins;
  };

  const activityChartData = {
    labels: ["00:00", "04:00", "08:00", "12:00", "16:00", "20:00", "24:00"],
    datasets: [{
      data: events.length > 0 ? calculateActivityData() : [0, 0, 0, 0, 0, 0, 0],
      borderColor: "#7c5cff",
      backgroundColor: "rgba(124,92,255,.15)",
      fill: true,
      tension: 0.4,
      borderWidth: 3,
      pointRadius: 2
    }]
  };

  const activityChartOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { display: false } },
    scales: {
      x: { grid: { display: false }, ticks: { color: "#62708c", font: { size: 9 } } },
      y: { grid: { color: "rgba(80,100,140,.08)" }, ticks: { color: "#62708c", font: { size: 9 } } }
    }
  };

  const riskChartData = {
    labels: ["Critical", "High", "Medium", "Low"],
    datasets: [{
      data: stats?.risk_distribution || [0, 0, 0, 0],
      backgroundColor: ["#ef4444", "#f97316", "#a855f7", "#3b82f6"],
      borderWidth: 0
    }]
  };

  const riskChartOptions = {
    responsive: true,
    maintainAspectRatio: false,
    cutout: "68%",
    plugins: {
      legend: { position: "bottom", labels: { color: "#8997b2", font: { size: 9 }, padding: 15 } }
    }
  };

  const getEventIcon = (type = '') => {
    if (type.includes('USB')) return <Usb size={16} />;
    if (type.includes('PROMPT') || type.includes('AI')) return <BrainCircuit size={16} />;
    if (type.includes('CLOUD') || type.includes('SHARE') || type.includes('SAAS')) return <Cloud size={16} />;
    if (type.includes('EMAIL')) return <Mail size={16} />;
    if (type.includes('FILE')) return <Monitor size={16} />;
    if (type.includes('CLIPBOARD')) return <ScanSearch size={16} />;
    return <ShieldCheck size={16} />;
  };

  const getEventColorClass = (severity = '') => {
    if (severity === 'CRITICAL' || severity === 'HIGH') return 'red';
    if (severity === 'MEDIUM') return 'purple';
    if (severity === 'LOW') return 'blue';
    return 'orange';
  };

  // Handlers for Live Interactive Evaluation API calls
  const handleGenAiEvaluate = async () => {
    setGenaiLoading(true);
    try {
      const res = await fetch(`${apiBase}/genai/evaluate_prompt`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
        body: JSON.stringify({
          user_id: 'security_analyst@aepttas.com',
          application: genaiApp,
          destination_ai: genaiDest,
          prompt_text: genaiPrompt
        })
      });
      const data = await res.json();
      setGenaiResult(data);
      fetchData();
    } catch (e) {
      console.error(e);
    }
    setGenaiLoading(false);
  };

  const handleEmailEvaluate = async () => {
    setEmailLoading(true);
    try {
      const res = await fetch(`${apiBase}/email/evaluate_email`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
        body: JSON.stringify({
          sender: emailSender,
          recipients: emailRecipients.split(',').map(r => r.trim()),
          subject: emailSubject,
          body_text: emailBody,
          attachment_texts: [emailAttachment]
        })
      });
      const data = await res.json();
      setEmailResult(data);
      fetchData();
    } catch (e) {
      console.error(e);
    }
    setEmailLoading(false);
  };

  const handleCloudEvaluate = async () => {
    setCloudLoading(true);
    try {
      const res = await fetch(`${apiBase}/cloud/evaluate_upload`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
        body: JSON.stringify({
          user_id: 'john.doe@aepttas.com',
          destination_url: cloudUrl,
          file_name: cloudFileName,
          extracted_text: cloudText
        })
      });
      const data = await res.json();
      setCloudResult(data);
      fetchData();
    } catch (e) {
      console.error(e);
    }
    setCloudLoading(false);
  };

  const handleMobileEvaluate = async () => {
    setMobileLoading(true);
    try {
      const res = await fetch(`${apiBase}/mobile/evaluate_event`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
        body: JSON.stringify({
          device_id: mobileDeviceId,
          event_type: mobileEventType,
          app_source: mobileSourceApp,
          app_destination: mobileDestApp,
          extracted_text: mobileText
        })
      });
      const data = await res.json();
      setMobileResult(data);
      fetchData();
    } catch (e) {
      console.error(e);
    }
    setMobileLoading(false);
  };

  const handleDiscoveryScan = async () => {
    setDiscLoading(true);
    try {
      const res = await fetch(`${apiBase}/discovery/evaluate_file`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
        body: JSON.stringify({
          host_id: discHost,
          scan_target: 'LOCAL_DISK',
          file_path: discPath,
          extracted_text: discText
        })
      });
      const data = await res.json();
      setDiscResult(data);
      fetchData();
    } catch (e) {
      console.error(e);
    }
    setDiscLoading(false);
  };

  const handleOcrProcess = async () => {
    setOcrLoading(true);
    try {
      // Create sample base64 string from text
      const b64 = btoa(ocrSimText);
      const res = await fetch(`${apiBase}/ocr/process_image`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
        body: JSON.stringify({
          user_id: ocrUserId,
          image_name: ocrImageName,
          base64_image: b64
        })
      });
      const data = await res.json();
      setOcrResult(data);
      fetchData();
    } catch (e) {
      console.error(e);
    }
    setOcrLoading(false);
  };

  const handleEdmUpload = async () => {
    setEdmLoading(true);
    try {
      const formData = new FormData();
      const blob = new Blob([edmCsvText], { type: 'text/csv' });
      formData.append('file', blob, 'hr_records.csv');

      const res = await fetch(`${apiBase}/edm/upload`, {
        method: 'POST',
        headers: { 'X-API-Key': apiKey },
        body: formData
      });
      const data = await res.json();
      setEdmResult(data);
      fetchData();
    } catch (e) {
      console.error(e);
    }
    setEdmLoading(false);
  };

  // Group events by hostname for Endpoints View
  const endpointsList = React.useMemo(() => {
    const map = {};
    events.forEach(e => {
      const host = e.hostname || 'Local-Windows-Agent';
      if (!map[host]) {
        map[host] = {
          hostname: host,
          last_event: e.timestamp,
          total_events: 0,
          incidents: 0,
          platform: 'Windows 11 Enterprise (Agent v2.1)'
        };
      }
      map[host].total_events++;
      if (e.severity === 'HIGH' || e.severity === 'CRITICAL') {
        map[host].incidents++;
      }
    });
    // Ensure default agent is displayed
    if (Object.keys(map).length === 0) {
      map['Local-Windows-Agent'] = {
        hostname: 'Local-Windows-Agent',
        last_event: new Date().toISOString(),
        total_events: 0,
        incidents: 0,
        platform: 'Windows 11 Enterprise (Rust Agent v2.1)'
      };
    }
    return Object.values(map);
  }, [events]);

  return (
    <>
      {/* ================= SIDEBAR ================= */}
      <aside className="sidebar" id="sidebar">
        <div className="brand">
          <div className="logo">
            <Shield size={24} color="white" />
          </div>
          <div>
            <div className="brand-name">AepttasShield</div>
            <div className="brand-sub">Enterprise DLP</div>
          </div>
        </div>

        <div className="section-title">Security</div>
        <button className={`nav-item ${activeView === 'dashboard' ? 'active' : ''}`} onClick={() => handleNavClick('dashboard', 'Security Dashboard')}>
          <LayoutDashboard size={16} /> Dashboard
        </button>

        <div className="section-title">Protection</div>
        <button className={`nav-item ${activeView === 'Endpoints' ? 'active' : ''}`} onClick={() => handleNavClick('Endpoints', 'Endpoints')}>
          <Monitor size={16} /> Endpoints
        </button>
        <button className={`nav-item ${activeView === 'GenAI' ? 'active' : ''}`} onClick={() => handleNavClick('GenAI', 'GenAI / LLM Guard')}>
          <BrainCircuit size={16} /> GenAI / LLM Guard
        </button>
        <button className={`nav-item ${activeView === 'Email' ? 'active' : ''}`} onClick={() => handleNavClick('Email', 'Email DLP')}>
          <Mail size={16} /> Email DLP
        </button>
        <button className={`nav-item ${activeView === 'USB' ? 'active' : ''}`} onClick={() => handleNavClick('USB', 'USB & Removable Media')}>
          <Usb size={16} /> USB & Removable Media
        </button>
        <button className={`nav-item ${activeView === 'Cloud' ? 'active' : ''}`} onClick={() => handleNavClick('Cloud', 'Cloud / CASB')}>
          <Cloud size={16} /> Cloud / CASB
        </button>
        <button className={`nav-item ${activeView === 'Mobile' ? 'active' : ''}`} onClick={() => handleNavClick('Mobile', 'Mobile / Android')}>
          <Smartphone size={16} /> Mobile / Android
        </button>

        <div className="section-title">Data Security</div>
        <button className={`nav-item ${activeView === 'Discovery' ? 'active' : ''}`} onClick={() => handleNavClick('Discovery', 'Data Discovery')}>
          <Database size={16} /> Data Discovery
        </button>
        <button className={`nav-item ${activeView === 'Classification' ? 'active' : ''}`} onClick={() => handleNavClick('Classification', 'Data Classification')}>
          <ScanSearch size={16} /> Data Classification
        </button>
        <button className={`nav-item ${activeView === 'Lineage' ? 'active' : ''}`} onClick={() => handleNavClick('Lineage', 'Data Lineage')}>
          <GitBranch size={16} /> Data Lineage
        </button>
        <button className={`nav-item ${activeView === 'OCR' ? 'active' : ''}`} onClick={() => handleNavClick('OCR', 'OCR Scanner')}>
          <FileKey size={16} /> OCR
        </button>
        <button className={`nav-item ${activeView === 'EDM' ? 'active' : ''}`} onClick={() => handleNavClick('EDM', 'Exact Data Match')}>
          <FileText size={16} /> Exact Data Match
        </button>

        <div className="section-title">Policy</div>
        <button className={`nav-item ${activeView === 'Policies' ? 'active' : ''}`} onClick={() => handleNavClick('Policies', 'Policies Engine')}>
          <ShieldCheck size={16} /> Policies
        </button>
        <button className={`nav-item ${activeView === 'Compliance' ? 'active' : ''}`} onClick={() => handleNavClick('Compliance', 'Compliance Matrix')}>
          <LockKeyhole size={16} /> Compliance
        </button>

        <div className="section-title">Incidents</div>
        <button className={`nav-item ${activeView === 'Incidents' ? 'active' : ''}`} onClick={() => handleNavClick('Incidents', 'Incident Command Center')}>
          <AlertTriangle size={16} /> Incidents
        </button>

        <div className="section-title">Intelligence</div>
        <button className={`nav-item ${activeView === 'UEBA' ? 'active' : ''}`} onClick={() => handleNavClick('UEBA', 'UEBA Risk Analytics')}>
          <Users size={16} /> UEBA
        </button>
        <button className={`nav-item ${activeView === 'RiskAnalytics' ? 'active' : ''}`} onClick={() => handleNavClick('RiskAnalytics', 'Risk Analytics')}>
          <Activity size={16} /> Risk Analytics
        </button>

        <div className="section-title">Administration</div>
        <button className={`nav-item ${activeView === 'Integrations' ? 'active' : ''}`} onClick={() => handleNavClick('Integrations', 'System Integrations')}>
          <Network size={16} /> Integrations
        </button>
        <button className={`nav-item ${activeView === 'Settings' ? 'active' : ''}`} onClick={() => handleNavClick('Settings', 'Settings')}>
          <Settings size={16} /> Settings
        </button>

        <div className="status-box">
          <div className="status">
            <span className={`status-dot ${health === 'healthy' ? '' : 'error'}`}></span>
            <div>
              <div className="status-title">FastAPI Backend</div>
              <div className="status-text">{health === 'healthy' ? 'Connected (127.0.0.1:8000)' : 'Backend connection error'}</div>
            </div>
          </div>
        </div>
      </aside>

      {/* ================= MAIN CONTENT ================= */}
      <main className="main">
        <header className="topbar">
          <div className="search">
            <Search size={16} />
            <input 
              type="text" 
              placeholder="Search events, hostnames, processes, rules..." 
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
          </div>
          <div className="top-actions">
            <button className="icon-btn" onClick={fetchData} title="Refresh real data"><RefreshCw size={16} /></button>
            <button className="icon-btn"><Bell size={16} /></button>
            <div className="user">
              <div className="avatar">AD</div>
              <div>
                <div className="user-name">Security Admin</div>
                <div className="user-role">AepttasShield Enterprise</div>
              </div>
            </div>
          </div>
        </header>

        <section className="content">
          <div className="page-header">
            <div>
              <div className="overline">SECURITY OPERATIONS</div>
              <h1 className="page-title">{moduleName}</h1>
              <p className="page-description">
                Real-time Enterprise Data Loss Prevention & Threat Visibility
              </p>
            </div>
            <div className="actions">
              <button className="btn" onClick={fetchData}><RefreshCw size={14} /> Refresh Data</button>
              <button className="btn btn-primary">
                <Activity size={14} style={{ marginRight: '6px' }} />
                Live Agent Monitor
              </button>
            </div>
          </div>

          {/* ================= VIEW 1: DASHBOARD ================= */}
          {activeView === 'dashboard' && (
            <div>
              <div className="kpis">
                <div className="card kpi">
                  <div className="kpi-top">
                    <div className="kpi-icon"><ShieldCheck size={20} /></div>
                  </div>
                  <div className="kpi-value">{stats?.posture || 100}%</div>
                  <div className="kpi-label">Security Posture</div>
                  <div className="progress"><span style={{ width: `${stats?.posture || 100}%` }}></span></div>
                </div>

                <div className="card kpi">
                  <div className="kpi-top">
                    <div className="kpi-icon"><Monitor size={20} /></div>
                  </div>
                  <div className="kpi-value">{stats?.protected_endpoints || endpointsList.length}</div>
                  <div className="kpi-label">Protected Endpoints</div>
                  <div className="progress"><span style={{ width: '100%' }}></span></div>
                </div>

                <div className="card kpi">
                  <div className="kpi-top">
                    <div className="kpi-icon"><AlertTriangle size={20} /></div>
                  </div>
                  <div className="kpi-value">{stats?.active_incidents || 0}</div>
                  <div className="kpi-label">Active Incidents</div>
                  <div className="progress"><span style={{ width: stats?.active_incidents > 0 ? '100%' : '0%' }}></span></div>
                </div>

                <div className="card kpi">
                  <div className="kpi-top">
                    <div className="kpi-icon"><Bot size={20} /></div>
                  </div>
                  <div className="kpi-value">{stats?.genai_blocks || 0}</div>
                  <div className="kpi-label">GenAI Redactions & Blocks</div>
                  <div className="progress"><span style={{ width: stats?.genai_blocks > 0 ? '100%' : '0%' }}></span></div>
                </div>
              </div>

              <div className="two-column">
                <div className="card panel">
                  <div className="panel-header">
                    <div>
                      <div className="panel-title">DLP Event Activity Timeline</div>
                      <div className="panel-subtitle">Real-time policy violations ingested over time</div>
                    </div>
                  </div>
                  <div className="chart-container">
                    <Line data={activityChartData} options={activityChartOptions} />
                  </div>
                </div>

                <div className="card panel">
                  <div className="panel-header">
                    <div>
                      <div className="panel-title">Risk Severity Breakdown</div>
                      <div className="panel-subtitle">Current incident severity distribution</div>
                    </div>
                  </div>
                  <div className="chart-container">
                    <Doughnut data={riskChartData} options={riskChartOptions} />
                  </div>
                </div>
              </div>

              <div className="card events">
                <div className="panel-header">
                  <div>
                    <div className="panel-title">Recent Security Events ({filteredEvents.length})</div>
                    <div className="panel-subtitle">Live real-time event pipeline from Rust Agent & Backend APIs</div>
                  </div>
                </div>

                {filteredEvents.length > 0 ? (
                  filteredEvents.slice(0, 10).map((evt, idx) => (
                    <div className="event" key={idx} onClick={() => setSelectedIncident(evt)} style={{ cursor: 'pointer' }}>
                      <div className={`event-icon ${getEventColorClass(evt.severity)}`}>
                        {getEventIcon(evt.event_type)}
                      </div>
                      <div className="event-info">
                        <div className="event-title">{evt.event_type} Policy Enforced</div>
                        <div className="event-detail">
                          Target: {evt.file_name || evt.source_path || evt.drive_letter || 'N/A'} (by {evt.process_name || 'Unknown'}) | Host: {evt.hostname || 'Local'}
                        </div>
                      </div>
                      <span className={`badge badge-${evt.severity}`}>
                        {evt.severity}
                      </span>
                      <span className="time">{new Date(evt.timestamp).toLocaleTimeString()}</span>
                    </div>
                  ))
                ) : (
                  <div style={{ padding: '30px', textAlign: 'center', color: '#8997b2' }}>
                    No events detected yet. Perform real operations or use module test tools to trigger events.
                  </div>
                )}
              </div>
            </div>
          )}

          {/* ================= VIEW 2: ENDPOINTS ================= */}
          {activeView === 'Endpoints' && (
            <div className="card panel">
              <div className="panel-header">
                <div>
                  <div className="panel-title">Active Endpoint Agents ({endpointsList.length})</div>
                  <div className="panel-subtitle">Rust agent telemetry and monitoring status</div>
                </div>
              </div>
              <div className="table-responsive">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Hostname</th>
                      <th>OS Platform</th>
                      <th>Agent Status</th>
                      <th>Total Ingested Events</th>
                      <th>Active Incidents</th>
                      <th>Last Heartbeat</th>
                    </tr>
                  </thead>
                  <tbody>
                    {endpointsList.map((ep, i) => (
                      <tr key={i}>
                        <td style={{ fontWeight: '700', color: 'white' }}>{ep.hostname}</td>
                        <td>{ep.platform}</td>
                        <td><span className="action-badge action-ALLOW">ONLINE / ACTIVE</span></td>
                        <td>{ep.total_events}</td>
                        <td>{ep.incidents > 0 ? <span className="action-badge action-BLOCK">{ep.incidents} Incidents</span> : <span className="action-badge action-ALLOW">0</span>}</td>
                        <td>{new Date(ep.last_event).toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* ================= VIEW 3: GENAI / LLM GUARD ================= */}
          {activeView === 'GenAI' && (
            <div>
              <div className="grid-2">
                <div className="card test-card">
                  <div className="panel-title" style={{ marginBottom: '14px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <BrainCircuit size={18} color="#c084fc" /> Interactive GenAI Prompt Redaction Tester
                  </div>
                  <div className="sample-btns">
                    <span style={{ fontSize: '10px', color: '#687793', alignSelf: 'center' }}>Test Prompts:</span>
                    <button className="sample-btn" onClick={() => setGenaiPrompt("Can you summarize patient John Smith's SSN 987-65-4321 and CC 4532-1234-5678-9012?")}>PII & Credit Card</button>
                    <button className="sample-btn" onClick={() => setGenaiPrompt("Here is our AWS master secret: AKIAIOSFODNN7EXAMPLE and sk_live_99887766554433")}>API Keys & Secrets</button>
                    <button className="sample-btn" onClick={() => setGenaiPrompt("Explain how machine learning works in python.")}>Clean Public Prompt</button>
                  </div>
                  <div className="form-group">
                    <label>Destination LLM</label>
                    <select className="form-control" value={genaiDest} onChange={e => setGenaiDest(e.target.value)}>
                      <option value="ChatGPT">ChatGPT (OpenAI)</option>
                      <option value="Claude">Claude (Anthropic)</option>
                      <option value="Gemini">Gemini (Google)</option>
                      <option value="Microsoft Copilot">Microsoft Copilot</option>
                    </select>
                  </div>
                  <div className="form-group">
                    <label>User Prompt</label>
                    <textarea className="form-control" value={genaiPrompt} onChange={e => setGenaiPrompt(e.target.value)} rows={4} />
                  </div>
                  <button className="btn btn-primary" onClick={handleGenAiEvaluate} disabled={genaiLoading}>
                    {genaiLoading ? <RefreshCw className="spin" size={14} /> : <Send size={14} />} Evaluate & Redact Prompt
                  </button>
                </div>

                <div className="card test-card">
                  <div className="panel-title" style={{ marginBottom: '14px' }}>Real-time LLM Guard Evaluation Output</div>
                  {genaiResult ? (
                    <div className="result-box">
                      <div className="result-header">
                        <span className="result-title">Enforcement Action</span>
                        <span className={`action-badge action-${genaiResult.action}`}>{genaiResult.action}</span>
                      </div>
                      <div style={{ fontSize: '11px', color: '#94a3b8', marginBottom: '8px' }}>
                        {genaiResult.reason || 'Prompt inspected cleanly without policy violations.'}
                      </div>
                      <div style={{ fontSize: '10px', fontWeight: '700', color: '#64748b', marginBottom: '4px' }}>Scrubbed Prompt Sent to LLM:</div>
                      <div className="code-block">{genaiResult.scrubbed_prompt}</div>
                      {genaiResult.findings && genaiResult.findings.length > 0 && (
                        <div className="findings-list">
                          <div style={{ fontSize: '10px', fontWeight: '700', color: '#f87171', marginTop: '10px', marginBottom: '4px' }}>Detected Sensitive Data:</div>
                          {genaiResult.findings.map((f, i) => (
                            <div key={i} className="finding-item">
                              <span className="tag tag-compliance">{f.rule_id}</span>
                              <strong>{f.detector}</strong>: Matched sensitive pattern in prompt.
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  ) : (
                    <div style={{ padding: '40px', textAlign: 'center', color: '#64748b', fontSize: '11px' }}>
                      Click "Evaluate & Redact Prompt" to test real-time PII/Secrets scrubbing before sending data to an LLM.
                    </div>
                  )}
                </div>
              </div>

              <div className="card panel">
                <div className="panel-title" style={{ marginBottom: '12px' }}>GenAI Audit Events Log</div>
                <div className="table-responsive">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Timestamp</th>
                        <th>Event Type</th>
                        <th>User</th>
                        <th>Destination AI</th>
                        <th>Action</th>
                        <th>Rule ID</th>
                      </tr>
                    </thead>
                    <tbody>
                      {events.filter(e => e.channel === 'GenAI' || e.event_type?.includes('PROMPT') || e.event_type?.includes('AI')).map((e, i) => (
                        <tr key={i}>
                          <td>{new Date(e.timestamp).toLocaleString()}</td>
                          <td>{e.event_type}</td>
                          <td>{e.hostname}</td>
                          <td>{e.destination || 'ChatGPT'}</td>
                          <td><span className={`action-badge action-${e.action || 'REDACT'}`}>{e.action || 'REDACT'}</span></td>
                          <td>{e.rule_id || 'AI-001'}</td>
                        </tr>
                      ))}
                      {events.filter(e => e.channel === 'GenAI' || e.event_type?.includes('PROMPT')).length === 0 && (
                        <tr><td colSpan={6} style={{ textAlign: 'center', color: '#64748b' }}>No GenAI events logged yet. Use the tool above to generate live audit events.</td></tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* ================= VIEW 4: EMAIL DLP ================= */}
          {activeView === 'Email' && (
            <div>
              <div className="grid-2">
                <div className="card test-card">
                  <div className="panel-title" style={{ marginBottom: '14px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <Mail size={18} color="#60a5fa" /> Outgoing Email DLP Inspector
                  </div>
                  <div className="sample-btns">
                    <button className="sample-btn" onClick={() => { setEmailRecipients("internal.bob@aepttas.com"); setEmailBody("Regular project status email."); setEmailAttachment("Public doc"); }}>Internal Clean Email</button>
                    <button className="sample-btn" onClick={() => { setEmailRecipients("hacker@external.com"); setEmailBody("Here is employee SSN 987-65-4321 and CC 4532-1234-5678-9012."); setEmailAttachment("Clean attachment"); }}>External Sensitive Body (Quarantine)</button>
                    <button className="sample-btn" onClick={() => { setEmailRecipients("contractor@vendor.org"); setEmailBody("Hello, please find the attachment."); setEmailAttachment("Confidential Payroll SSN 987-65-4321"); }}>External Sensitive Attachment (Strip)</button>
                  </div>
                  <div className="form-group">
                    <label>Sender Email</label>
                    <input className="form-control" value={emailSender} onChange={e => setEmailSender(e.target.value)} />
                  </div>
                  <div className="form-group">
                    <label>Recipients (Comma Separated)</label>
                    <input className="form-control" value={emailRecipients} onChange={e => setEmailRecipients(e.target.value)} />
                  </div>
                  <div className="form-group">
                    <label>Email Subject</label>
                    <input className="form-control" value={emailSubject} onChange={e => setEmailSubject(e.target.value)} />
                  </div>
                  <div className="form-group">
                    <label>Email Body Text</label>
                    <textarea className="form-control" value={emailBody} onChange={e => setEmailBody(e.target.value)} rows={2} />
                  </div>
                  <div className="form-group">
                    <label>Attachment Text</label>
                    <textarea className="form-control" value={emailAttachment} onChange={e => setEmailAttachment(e.target.value)} rows={2} />
                  </div>
                  <button className="btn btn-primary" onClick={handleEmailEvaluate} disabled={emailLoading}>
                    {emailLoading ? <RefreshCw className="spin" size={14} /> : <Send size={14} />} Scan & Evaluate Email
                  </button>
                </div>

                <div className="card test-card">
                  <div className="panel-title" style={{ marginBottom: '14px' }}>Email DLP Policy Enforcement Result</div>
                  {emailResult ? (
                    <div className="result-box">
                      <div className="result-header">
                        <span className="result-title">Enforcement Action</span>
                        <span className={`action-badge action-${emailResult.action}`}>{emailResult.action}</span>
                      </div>
                      <div style={{ fontSize: '11px', color: '#94a3b8', marginBottom: '8px' }}>
                        {emailResult.reason || 'Email inspected cleanly without policy violations.'}
                      </div>
                      {emailResult.stripped_attachments && emailResult.stripped_attachments.length > 0 && (
                        <div style={{ background: 'rgba(239, 68, 68, 0.1)', padding: '8px', borderRadius: '6px', color: '#f87171', fontSize: '10px', marginBottom: '8px' }}>
                          Stripped Attachment Indices: {emailResult.stripped_attachments.join(', ')}
                        </div>
                      )}
                      {emailResult.findings && emailResult.findings.length > 0 && (
                        <div className="findings-list">
                          <div style={{ fontSize: '10px', fontWeight: '700', color: '#f87171', marginBottom: '4px' }}>Policy Findings:</div>
                          {emailResult.findings.map((f, i) => (
                            <div key={i} className="finding-item">
                              <span className="tag tag-compliance">{f.rule_id}</span>
                              <strong>{f.detector}</strong>: Sensitive match found in {f.source || 'content'}.
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  ) : (
                    <div style={{ padding: '40px', textAlign: 'center', color: '#64748b', fontSize: '11px' }}>
                      Test outgoing emails to evaluate Quarantine vs Attachment Stripping vs Allow policy enforcement.
                    </div>
                  )}
                </div>
              </div>

              <div className="card panel">
                <div className="panel-title" style={{ marginBottom: '12px' }}>Email DLP Audit Log</div>
                <div className="table-responsive">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Timestamp</th>
                        <th>Event Type</th>
                        <th>Sender</th>
                        <th>Destination / Recipients</th>
                        <th>Action</th>
                        <th>Rule ID</th>
                      </tr>
                    </thead>
                    <tbody>
                      {events.filter(e => e.channel === 'Email' || e.event_type?.includes('EMAIL')).map((e, i) => (
                        <tr key={i}>
                          <td>{new Date(e.timestamp).toLocaleString()}</td>
                          <td>{e.event_type}</td>
                          <td>{e.hostname}</td>
                          <td>{e.destination || 'External Recipient'}</td>
                          <td><span className={`action-badge action-${e.action || 'QUARANTINE'}`}>{e.action || 'QUARANTINE'}</span></td>
                          <td>{e.rule_id || 'DLP-002'}</td>
                        </tr>
                      ))}
                      {events.filter(e => e.channel === 'Email' || e.event_type?.includes('EMAIL')).length === 0 && (
                        <tr><td colSpan={6} style={{ textAlign: 'center', color: '#64748b' }}>No Email DLP events logged yet. Use the tool above to run outgoing scans.</td></tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* ================= VIEW 5: USB & REMOVABLE MEDIA ================= */}
          {activeView === 'USB' && (
            <div className="card panel">
              <div className="panel-header">
                <div>
                  <div className="panel-title">USB Hardware & Removable Media Monitoring</div>
                  <div className="panel-subtitle">Windows CfgMgr32.dll hardware detection & Correlation Engine file transfers</div>
                </div>
              </div>
              <div className="table-responsive">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Timestamp</th>
                      <th>Event Type</th>
                      <th>Drive / Device</th>
                      <th>Process Name</th>
                      <th>Severity</th>
                      <th>Hostname</th>
                    </tr>
                  </thead>
                  <tbody>
                    {events.filter(e => e.event_type?.includes('USB') || e.source_path?.includes(':\\')).map((e, i) => (
                      <tr key={i}>
                        <td>{new Date(e.timestamp).toLocaleString()}</td>
                        <td style={{ fontWeight: '700', color: 'white' }}>{e.event_type}</td>
                        <td>{e.drive_letter || e.file_name || e.source_path || 'USB Mass Storage'}</td>
                        <td>{e.process_name || 'System'}</td>
                        <td><span className={`badge badge-${e.severity}`}>{e.severity}</span></td>
                        <td>{e.hostname}</td>
                      </tr>
                    ))}
                    {events.filter(e => e.event_type?.includes('USB') || e.source_path?.includes(':\\')).length === 0 && (
                      <tr><td colSpan={6} style={{ textAlign: 'center', color: '#64748b' }}>No USB events recorded yet. Plug in a USB flash drive or copy a file to a removable volume to trigger live hardware alerts.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* ================= VIEW 6: CLOUD / CASB ================= */}
          {activeView === 'Cloud' && (
            <div>
              <div className="grid-2">
                <div className="card test-card">
                  <div className="panel-title" style={{ marginBottom: '14px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <Cloud size={18} color="#38bdf8" /> Cloud / CASB Web Upload Evaluator
                  </div>
                  <div className="sample-btns">
                    <button className="sample-btn" onClick={() => { setCloudUrl("https://drive.google.com/upload"); setCloudText("Clean document"); }}>Trusted Domain (Drive.google.com)</button>
                    <button className="sample-btn" onClick={() => { setCloudUrl("https://anonfiles.com/upload"); setCloudText("SSN 987-65-4321 and CC 4532-1234-5678-9012"); }}>Untrusted Domain + Sensitive Data</button>
                  </div>
                  <div className="form-group">
                    <label>Destination Web URL</label>
                    <input className="form-control" value={cloudUrl} onChange={e => setCloudUrl(e.target.value)} />
                  </div>
                  <div className="form-group">
                    <label>File Name</label>
                    <input className="form-control" value={cloudFileName} onChange={e => setCloudFileName(e.target.value)} />
                  </div>
                  <div className="form-group">
                    <label>File Content / Text</label>
                    <textarea className="form-control" value={cloudText} onChange={e => setCloudText(e.target.value)} rows={3} />
                  </div>
                  <button className="btn btn-primary" onClick={handleCloudEvaluate} disabled={cloudLoading}>
                    {cloudLoading ? <RefreshCw className="spin" size={14} /> : <Upload size={14} />} Evaluate Cloud Upload
                  </button>
                </div>

                <div className="card test-card">
                  <div className="panel-title" style={{ marginBottom: '14px' }}>CASB Upload Enforcement Result</div>
                  {cloudResult ? (
                    <div className="result-box">
                      <div className="result-header">
                        <span className="result-title">Enforcement Action</span>
                        <span className={`action-badge action-${cloudResult.action}`}>{cloudResult.action}</span>
                      </div>
                      <div style={{ fontSize: '11px', color: '#94a3b8', marginBottom: '8px' }}>
                        {cloudResult.reason || 'Destination domain classified as trusted.'}
                      </div>
                      {cloudResult.findings && cloudResult.findings.length > 0 && (
                        <div className="findings-list">
                          {cloudResult.findings.map((f, i) => (
                            <div key={i} className="finding-item">
                              <span className="tag tag-compliance">{f.rule_id}</span>
                              <strong>{f.detector}</strong>: Unauthorized Cloud Share.
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  ) : (
                    <div style={{ padding: '40px', textAlign: 'center', color: '#64748b', fontSize: '11px' }}>
                      Test web file uploads to evaluate trusted domain classification and automated cloud CASB blocking.
                    </div>
                  )}
                </div>
              </div>

              <div className="card panel">
                <div className="panel-title" style={{ marginBottom: '12px' }}>Cloud / CASB Audit Log</div>
                <div className="table-responsive">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Timestamp</th>
                        <th>Event Type</th>
                        <th>User</th>
                        <th>Destination</th>
                        <th>Action</th>
                        <th>Rule ID</th>
                      </tr>
                    </thead>
                    <tbody>
                      {events.filter(e => e.channel === 'Cloud' || e.event_type?.includes('SHARE') || e.event_type?.includes('CLOUD')).map((e, i) => (
                        <tr key={i}>
                          <td>{new Date(e.timestamp).toLocaleString()}</td>
                          <td>{e.event_type}</td>
                          <td>{e.hostname}</td>
                          <td>{e.destination || 'Google Workspace'}</td>
                          <td><span className={`action-badge action-${e.action || 'BLOCK'}`}>{e.action || 'BLOCK'}</span></td>
                          <td>{e.rule_id || 'CASB-001'}</td>
                        </tr>
                      ))}
                      {events.filter(e => e.channel === 'Cloud' || e.event_type?.includes('SHARE')).length === 0 && (
                        <tr><td colSpan={6} style={{ textAlign: 'center', color: '#64748b' }}>No Cloud/CASB events logged yet. Use the tool above to run uploads.</td></tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* ================= VIEW 7: MOBILE / ANDROID ================= */}
          {activeView === 'Mobile' && (
            <div>
              <div className="grid-2">
                <div className="card test-card">
                  <div className="panel-title" style={{ marginBottom: '14px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <Smartphone size={18} color="#4ade80" /> Android Mobile MDM DLP Evaluator
                  </div>
                  <div className="sample-btns">
                    <button className="sample-btn" onClick={() => { setMobileEventType("CLIPBOARD"); setMobileSourceApp("CorpMail"); setMobileDestApp("WhatsApp"); setMobileText("SSN 987-65-4321"); }}>Corp &rarr; Personal Clipboard (Block)</button>
                    <button className="sample-btn" onClick={() => { setMobileEventType("CLIPBOARD"); setMobileSourceApp("CorpMail"); setMobileDestApp("CorpSlack"); setMobileText("SSN 987-65-4321"); }}>Corp &rarr; Corp Clipboard (Allow)</button>
                  </div>
                  <div className="form-group">
                    <label>Device ID</label>
                    <input className="form-control" value={mobileDeviceId} onChange={e => setMobileDeviceId(e.target.value)} />
                  </div>
                  <div className="form-group">
                    <label>Event Type</label>
                    <select className="form-control" value={mobileEventType} onChange={e => setMobileEventType(e.target.value)}>
                      <option value="CLIPBOARD">CLIPBOARD (App-to-App Transfer)</option>
                      <option value="SCREENSHOT">SCREENSHOT (OCR Image Capture)</option>
                    </select>
                  </div>
                  <div className="form-group">
                    <label>Source App</label>
                    <input className="form-control" value={mobileSourceApp} onChange={e => setMobileSourceApp(e.target.value)} />
                  </div>
                  <div className="form-group">
                    <label>Destination App</label>
                    <input className="form-control" value={mobileDestApp} onChange={e => setMobileDestApp(e.target.value)} />
                  </div>
                  <div className="form-group">
                    <label>Extracted Payload / OCR Text</label>
                    <textarea className="form-control" value={mobileText} onChange={e => setMobileText(e.target.value)} rows={2} />
                  </div>
                  <button className="btn btn-primary" onClick={handleMobileEvaluate} disabled={mobileLoading}>
                    {mobileLoading ? <RefreshCw className="spin" size={14} /> : <Send size={14} />} Evaluate Mobile Event
                  </button>
                </div>

                <div className="card test-card">
                  <div className="panel-title" style={{ marginBottom: '14px' }}>Android Policy Enforcement Result</div>
                  {mobileResult ? (
                    <div className="result-box">
                      <div className="result-header">
                        <span className="result-title">Enforcement Action</span>
                        <span className={`action-badge action-${mobileResult.action}`}>{mobileResult.action}</span>
                      </div>
                      <div style={{ fontSize: '11px', color: '#94a3b8', marginBottom: '8px' }}>
                        {mobileResult.reason || 'Transfer within authorized corporate container.'}
                      </div>
                      {mobileResult.findings && mobileResult.findings.length > 0 && (
                        <div className="findings-list">
                          {mobileResult.findings.map((f, i) => (
                            <div key={i} className="finding-item">
                              <span className="tag tag-compliance">{f.rule_id}</span>
                              <strong>{f.detector}</strong>: Sensitive cross-app leak detected.
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  ) : (
                    <div style={{ padding: '40px', textAlign: 'center', color: '#64748b', fontSize: '11px' }}>
                      Test Android mobile clipboard and screenshot event evaluation across app boundaries.
                    </div>
                  )}
                </div>
              </div>

              <div className="card panel">
                <div className="panel-title" style={{ marginBottom: '12px' }}>Mobile Audit Log</div>
                <div className="table-responsive">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Timestamp</th>
                        <th>Device ID</th>
                        <th>Event Type</th>
                        <th>Source App</th>
                        <th>Severity</th>
                      </tr>
                    </thead>
                    <tbody>
                      {events.filter(e => e.event_type?.includes('ANDROID') || e.event_type?.includes('SCREENSHOT')).map((e, i) => (
                        <tr key={i}>
                          <td>{new Date(e.timestamp).toLocaleString()}</td>
                          <td>{e.hostname}</td>
                          <td>{e.event_type}</td>
                          <td>{e.process_name || 'AndroidMDM'}</td>
                          <td><span className={`badge badge-${e.severity}`}>{e.severity}</span></td>
                        </tr>
                      ))}
                      {events.filter(e => e.event_type?.includes('ANDROID') || e.event_type?.includes('SCREENSHOT')).length === 0 && (
                        <tr><td colSpan={5} style={{ textAlign: 'center', color: '#64748b' }}>No mobile events logged yet. Use the tool above to trigger live scans.</td></tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* ================= VIEW 8: DATA DISCOVERY ================= */}
          {activeView === 'Discovery' && (
            <div>
              <div className="grid-2">
                <div className="card test-card">
                  <div className="panel-title" style={{ marginBottom: '14px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <Database size={18} color="#a855f7" /> Data Discovery Scanner at Rest
                  </div>
                  <div className="sample-btns">
                    <button className="sample-btn" onClick={() => { setDiscPath("C:\\HR\\Employees_2026.csv"); setDiscText("Employee Payroll: SSN 987-65-4321, Credit Card 4532-1234-5678-9012"); }}>Scan HR Payroll Spreadsheet</button>
                    <button className="sample-btn" onClick={() => { setDiscPath("C:\\Public\\Readme.txt"); setDiscText("Public software documentation file."); }}>Scan Clean Public File</button>
                  </div>
                  <div className="form-group">
                    <label>Hostname / Node</label>
                    <input className="form-control" value={discHost} onChange={e => setDiscHost(e.target.value)} />
                  </div>
                  <div className="form-group">
                    <label>File Path on Target Disk</label>
                    <input className="form-control" value={discPath} onChange={e => setDiscPath(e.target.value)} />
                  </div>
                  <div className="form-group">
                    <label>Extracted File Content</label>
                    <textarea className="form-control" value={discText} onChange={e => setDiscText(e.target.value)} rows={3} />
                  </div>
                  <button className="btn btn-primary" onClick={handleDiscoveryScan} disabled={discLoading}>
                    {discLoading ? <RefreshCw className="spin" size={14} /> : <ScanSearch size={14} />} Run Discovery Scan
                  </button>
                </div>

                <div className="card test-card">
                  <div className="panel-title" style={{ marginBottom: '14px' }}>Discovery Classification & Regulatory Tags</div>
                  {discResult ? (
                    <div className="result-box">
                      <div className="result-header">
                        <span className="result-title">Sensitivity Status</span>
                        <span className={`action-badge action-${discResult.is_sensitive ? 'BLOCK' : 'ALLOW'}`}>
                          {discResult.is_sensitive ? 'SENSITIVE DATA FOUND' : 'CLEAN FILE'}
                        </span>
                      </div>
                      <div style={{ fontSize: '10px', fontWeight: '700', color: '#64748b', marginTop: '10px', marginBottom: '4px' }}>Auto-Assigned Regulatory Tags:</div>
                      <div>
                        {discResult.classification_tags?.map((tag, i) => (
                          <span key={i} className="tag tag-compliance">{tag}</span>
                        ))}
                      </div>
                      {discResult.findings && (
                        <div className="findings-list">
                          <div style={{ fontSize: '10px', fontWeight: '700', color: '#f87171', marginTop: '10px', marginBottom: '4px' }}>Rule Violations:</div>
                          {discResult.findings.map((f, i) => (
                            <div key={i} className="finding-item">
                              <span className="tag tag-compliance">{f.rule_id}</span>
                              <strong>{f.detector}</strong>: Matched sensitive pattern in file at rest.
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  ) : (
                    <div style={{ padding: '40px', textAlign: 'center', color: '#64748b', fontSize: '11px' }}>
                      Run Data Discovery scanning to discover sensitive files at rest and auto-assign regulatory compliance tags.
                    </div>
                  )}
                </div>
              </div>

              <div className="card panel">
                <div className="panel-title" style={{ marginBottom: '12px' }}>Discovery Audit Events</div>
                <div className="table-responsive">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Timestamp</th>
                        <th>Target File Path</th>
                        <th>Node</th>
                        <th>Rule ID</th>
                        <th>Severity</th>
                      </tr>
                    </thead>
                    <tbody>
                      {events.filter(e => e.channel === 'Discovery' || e.event_type?.includes('SENSITIVE_DATA')).map((e, i) => (
                        <tr key={i}>
                          <td>{new Date(e.timestamp).toLocaleString()}</td>
                          <td>{e.metadata?.file_path || e.source_path || 'C:\\Finance\\Q4.xlsx'}</td>
                          <td>{e.hostname}</td>
                          <td>{e.rule_id || 'DISC-001'}</td>
                          <td><span className={`badge badge-${e.severity}`}>{e.severity}</span></td>
                        </tr>
                      ))}
                      {events.filter(e => e.channel === 'Discovery' || e.event_type?.includes('SENSITIVE_DATA')).length === 0 && (
                        <tr><td colSpan={5} style={{ textAlign: 'center', color: '#64748b' }}>No discovery events logged yet. Use the scan tool above.</td></tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* ================= VIEW 9: DATA CLASSIFICATION ================= */}
          {activeView === 'Classification' && (
            <div className="card panel">
              <div className="panel-header">
                <div>
                  <div className="panel-title">Enterprise Data Assets Classification</div>
                  <div className="panel-subtitle">Data classification hierarchy: RESTRICTED, CRITICAL, CONFIDENTIAL, PUBLIC</div>
                </div>
              </div>
              <div className="grid-3" style={{ marginBottom: '20px' }}>
                <div style={{ background: '#0e182e', padding: '16px', borderRadius: '10px', borderLeft: '4px solid #ef4444' }}>
                  <div style={{ fontSize: '10px', color: '#94a3b8' }}>RESTRICTED DATA</div>
                  <div style={{ fontSize: '22px', fontWeight: '800', color: 'white', marginTop: '6px' }}>{events.filter(e => e.data_class === 'RESTRICTED').length} Files</div>
                  <div style={{ fontSize: '9px', color: '#f87171', marginTop: '4px' }}>SSNs, Credit Cards, Medical Records</div>
                </div>
                <div style={{ background: '#0e182e', padding: '16px', borderRadius: '10px', borderLeft: '4px solid #f97316' }}>
                  <div style={{ fontSize: '10px', color: '#94a3b8' }}>CRITICAL DATA</div>
                  <div style={{ fontSize: '22px', fontWeight: '800', color: 'white', marginTop: '6px' }}>{events.filter(e => e.data_class === 'CRITICAL').length} Files</div>
                  <div style={{ fontSize: '9px', color: '#fb923c', marginTop: '4px' }}>API Keys, Credentials, CVV Codes</div>
                </div>
                <div style={{ background: '#0e182e', padding: '16px', borderRadius: '10px', borderLeft: '4px solid #3b82f6' }}>
                  <div style={{ fontSize: '10px', color: '#94a3b8' }}>CONFIDENTIAL DATA</div>
                  <div style={{ fontSize: '22px', fontWeight: '800', color: 'white', marginTop: '6px' }}>{events.filter(e => e.data_class === 'CONFIDENTIAL').length} Files</div>
                  <div style={{ fontSize: '9px', color: '#60a5fa', marginTop: '4px' }}>Financial Reports, Customer DBs</div>
                </div>
              </div>
            </div>
          )}

          {/* ================= VIEW 10: DATA LINEAGE ================= */}
          {activeView === 'Lineage' && (
            <div className="card panel">
              <div className="panel-header">
                <div>
                  <div className="panel-title">Cross-Channel Event Correlation Lineage</div>
                  <div className="panel-subtitle">Lineage tracking from source filesystem to USB, Cloud, Email, or GenAI</div>
                </div>
              </div>
              <div className="table-responsive">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Event ID</th>
                      <th>Timestamp</th>
                      <th>Source Channel</th>
                      <th>Event Action</th>
                      <th>Process / Application</th>
                      <th>Severity</th>
                    </tr>
                  </thead>
                  <tbody>
                    {events.map((e, i) => (
                      <tr key={i}>
                        <td style={{ fontFamily: 'monospace', color: '#38bdf8' }}>{e.event_id ? e.event_id.slice(0, 8) : `EVT-00${i}`}</td>
                        <td>{new Date(e.timestamp).toLocaleString()}</td>
                        <td><span className="tag tag-compliance">{e.channel || 'Endpoint'}</span></td>
                        <td>{e.action || e.event_type}</td>
                        <td>{e.process_name || 'System'}</td>
                        <td><span className={`badge badge-${e.severity}`}>{e.severity}</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* ================= VIEW 11: OCR SCANNER ================= */}
          {activeView === 'OCR' && (
            <div>
              <div className="grid-2">
                <div className="card test-card">
                  <div className="panel-title" style={{ marginBottom: '14px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <FileKey size={18} color="#f59e0b" /> Multimodal Image OCR Inspection
                  </div>
                  <div className="form-group">
                    <label>User ID</label>
                    <input className="form-control" value={ocrUserId} onChange={e => setOcrUserId(e.target.value)} />
                  </div>
                  <div className="form-group">
                    <label>Image Name</label>
                    <input className="form-control" value={ocrImageName} onChange={e => setOcrImageName(e.target.value)} />
                  </div>
                  <div className="form-group">
                    <label>Simulated Image Text (Base64 Encoded for API)</label>
                    <textarea className="form-control" value={ocrSimText} onChange={e => setOcrSimText(e.target.value)} rows={3} />
                  </div>
                  <button className="btn btn-primary" onClick={handleOcrProcess} disabled={ocrLoading}>
                    {ocrLoading ? <RefreshCw className="spin" size={14} /> : <FileKey size={14} />} Process Image OCR
                  </button>
                </div>

                <div className="card test-card">
                  <div className="panel-title" style={{ marginBottom: '14px' }}>OCR Extraction & Policy Results</div>
                  {ocrResult ? (
                    <div className="result-box">
                      <div className="result-header">
                        <span className="result-title">OCR Enforcement Action</span>
                        <span className={`action-badge action-${ocrResult.action}`}>{ocrResult.action}</span>
                      </div>
                      <div style={{ fontSize: '10px', fontWeight: '700', color: '#64748b', marginTop: '8px', marginBottom: '4px' }}>Extracted Vision Text:</div>
                      <div className="code-block">{ocrResult.extracted_text}</div>
                      {ocrResult.findings && (
                        <div className="findings-list">
                          {ocrResult.findings.map((f, i) => (
                            <div key={i} className="finding-item">
                              <span className="tag tag-compliance">{f.rule_id}</span>
                              <strong>{f.detector}</strong>: Sensitive image text detected.
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  ) : (
                    <div style={{ padding: '40px', textAlign: 'center', color: '#64748b', fontSize: '11px' }}>
                      Run OCR inspection to test Gemini Vision or rule-based image text extraction.
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* ================= VIEW 12: EXACT DATA MATCH (EDM) ================= */}
          {activeView === 'EDM' && (
            <div>
              <div className="grid-2">
                <div className="card test-card">
                  <div className="panel-title" style={{ marginBottom: '14px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <FileText size={18} color="#3b82f6" /> Exact Data Match (EDM) Structured CSV Indexer
                  </div>
                  <div className="form-group">
                    <label>Structured Database CSV Data</label>
                    <textarea className="form-control" value={edmCsvText} onChange={e => setEdmCsvText(e.target.value)} rows={6} />
                  </div>
                  <button className="btn btn-primary" onClick={handleEdmUpload} disabled={edmLoading}>
                    {edmLoading ? <RefreshCw className="spin" size={14} /> : <Upload size={14} />} Upload & Hash Index CSV
                  </button>
                </div>

                <div className="card test-card">
                  <div className="panel-title" style={{ marginBottom: '14px' }}>EDM Database Hash Index Status</div>
                  {edmResult ? (
                    <div className="result-box">
                      <div className="result-header">
                        <span className="result-title">Index Status</span>
                        <span className="action-badge action-ALLOW">SUCCESS</span>
                      </div>
                      <div style={{ fontSize: '11px', color: '#4ade80', marginTop: '8px' }}>
                        {edmResult.message}
                      </div>
                      <div style={{ fontSize: '10px', fontWeight: '700', color: '#64748b', marginTop: '10px', marginBottom: '4px' }}>Indexed Columns:</div>
                      <div>
                        {edmResult.indexed_columns?.map((col, i) => (
                          <span key={i} className="tag tag-compliance">{col}</span>
                        ))}
                      </div>
                    </div>
                  ) : (
                    <div style={{ padding: '40px', textAlign: 'center', color: '#64748b', fontSize: '11px' }}>
                      Upload a structured CSV to index exact fields with SHA-256 hashing for offline endpoint protection.
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* ================= VIEW 13: POLICIES ================= */}
          {activeView === 'Policies' && (
            <div className="card panel">
              <div className="panel-header">
                <div>
                  <div className="panel-title">Master Policy Engine Rules ({policies.length})</div>
                  <div className="panel-subtitle">Served dynamically via GET /api/v1/policies/sync to Rust Agent for offline SQLite cache</div>
                </div>
              </div>
              <div className="table-responsive">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Rule ID</th>
                      <th>Rule Name</th>
                      <th>Pattern Regex</th>
                      <th>Data Class</th>
                      <th>Framework Mappings</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {policies.map((p, i) => (
                      <tr key={i}>
                        <td style={{ fontWeight: '700', color: '#38bdf8' }}>{p.rule_id}</td>
                        <td style={{ color: 'white' }}>{p.name}</td>
                        <td style={{ fontFamily: 'monospace', fontSize: '10px', color: '#94a3b8' }}>{p.pattern}</td>
                        <td><span className="tag tag-compliance">{p.data_class}</span></td>
                        <td>
                          {p.frameworks?.map((fw, fi) => (
                            <span key={fi} className="tag">{fw}</span>
                          ))}
                        </td>
                        <td><span className="action-badge action-BLOCK">{p.action}</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* ================= VIEW 14: COMPLIANCE ================= */}
          {activeView === 'Compliance' && (
            <div className="card panel">
              <div className="panel-header">
                <div>
                  <div className="panel-title">Out-of-the-Box Regulatory Compliance Matrix</div>
                  <div className="panel-subtitle">Pre-configured regulatory frameworks and rule counts</div>
                </div>
              </div>
              <div className="grid-3">
                {[
                  { name: 'GDPR', region: 'Europe', desc: 'General Data Protection Regulation', rules: 12 },
                  { name: 'DPDP', region: 'India', desc: 'Digital Personal Data Protection Act', rules: 8 },
                  { name: 'HIPAA & HITECH', region: 'US Healthcare', desc: 'Health Insurance Portability Act', rules: 10 },
                  { name: 'PCI-DSS', region: 'Global Financial', desc: 'Payment Card Industry Security Standard', rules: 6 },
                  { name: 'SAMA & PDPL', region: 'Saudi Arabia', desc: 'Cybersecurity Regulatory Framework', rules: 7 },
                  { name: 'CCPA', region: 'California US', desc: 'California Consumer Privacy Act', rules: 5 },
                  { name: 'SOX & GLBA', region: 'US Financial', desc: 'Sarbanes-Oxley & Gramm-Leach-Bliley', rules: 9 },
                  { name: 'ISO 27001 & SOC2', region: 'Global Enterprise', desc: 'Information Security Management', rules: 15 }
                ].map((c, i) => (
                  <div key={i} style={{ background: '#0e182e', padding: '16px', borderRadius: '10px', border: '1px solid #1e2c4a' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <span style={{ fontWeight: '800', color: 'white', fontSize: '14px' }}>{c.name}</span>
                      <span className="action-badge action-ALLOW">{c.rules} Rules</span>
                    </div>
                    <div style={{ fontSize: '9px', color: '#38bdf8', marginTop: '4px' }}>{c.region}</div>
                    <div style={{ fontSize: '10px', color: '#94a3b8', marginTop: '6px' }}>{c.desc}</div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* ================= VIEW 15: INCIDENTS ================= */}
          {activeView === 'Incidents' && (
            <div className="card panel">
              <div className="panel-header">
                <div>
                  <div className="panel-title">Incident Command Center ({events.filter(e => e.severity === 'HIGH' || e.severity === 'CRITICAL').length})</div>
                  <div className="panel-subtitle">Filtered HIGH and CRITICAL severity DLP exfiltration alerts</div>
                </div>
              </div>
              <div className="table-responsive">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Timestamp</th>
                      <th>Severity</th>
                      <th>Event Type</th>
                      <th>Hostname</th>
                      <th>Target / Process</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {events.filter(e => e.severity === 'HIGH' || e.severity === 'CRITICAL').map((e, i) => (
                      <tr key={i}>
                        <td>{new Date(e.timestamp).toLocaleString()}</td>
                        <td><span className={`badge badge-${e.severity}`}>{e.severity}</span></td>
                        <td style={{ fontWeight: '700', color: 'white' }}>{e.event_type}</td>
                        <td>{e.hostname}</td>
                        <td>{e.file_name || e.source_path || e.process_name || 'N/A'}</td>
                        <td>
                          <button className="btn btn-sm btn-secondary" onClick={() => setSelectedIncident(e)}>
                            <Eye size={12} /> View Evidence
                          </button>
                        </td>
                      </tr>
                    ))}
                    {events.filter(e => e.severity === 'HIGH' || e.severity === 'CRITICAL').length === 0 && (
                      <tr><td colSpan={6} style={{ textAlign: 'center', color: '#64748b' }}>No active high/critical incidents. System operating securely.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* ================= VIEW 16: UEBA ================= */}
          {activeView === 'UEBA' && (
            <div className="card panel">
              <div className="panel-header">
                <div>
                  <div className="panel-title">UEBA User Risk Analytics Leaderboard</div>
                  <div className="panel-subtitle">Dynamic risk scores calculated via cross-module event correlation & after-hours activity flags</div>
                </div>
              </div>
              <div className="table-responsive">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>User / Hostname</th>
                      <th>Calculated Risk Score</th>
                      <th>Risk Status</th>
                      <th>Total Violations</th>
                      <th>After-Hours Flag</th>
                      <th>Channel Chaining</th>
                    </tr>
                  </thead>
                  <tbody>
                    {userRiskScores.map((u, i) => (
                      <tr key={i}>
                        <td style={{ fontWeight: '700', color: 'white' }}>{u.user || u.hostname}</td>
                        <td style={{ fontWeight: '800', fontSize: '14px', color: u.score > 50 ? '#f87171' : '#4ade80' }}>{u.score} / 100</td>
                        <td>
                          <span className={`action-badge action-${u.score > 50 ? 'BLOCK' : 'ALLOW'}`}>
                            {u.score > 50 ? 'HIGH RISK' : 'LOW RISK'}
                          </span>
                        </td>
                        <td>{u.violations || u.event_count || 1}</td>
                        <td>{u.after_hours ? <span className="action-badge action-BLOCK">YES (3 AM)</span> : <span className="action-badge action-ALLOW">NO</span>}</td>
                        <td>{u.chained ? <span className="action-badge action-STRIP_ATTACHMENTS">DETECTED</span> : <span className="action-badge action-ALLOW">NONE</span>}</td>
                      </tr>
                    ))}
                    {userRiskScores.length === 0 && (
                      <tr><td colSpan={6} style={{ textAlign: 'center', color: '#64748b' }}>No risk scores calculated yet. Trigger events to analyze behavior.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* ================= VIEW 17: RISK ANALYTICS ================= */}
          {activeView === 'RiskAnalytics' && (
            <div className="card panel">
              <div className="panel-header">
                <div>
                  <div className="panel-title">Enterprise Risk Analytics Overview</div>
                  <div className="panel-subtitle">Channel risk distribution & threat vector breakdown</div>
                </div>
              </div>
              <div className="grid-2">
                <div style={{ background: '#0e182e', padding: '16px', borderRadius: '10px' }}>
                  <div style={{ fontWeight: '700', marginBottom: '10px' }}>Vector Vulnerability Breakdown</div>
                  <div style={{ fontSize: '11px', color: '#94a3b8' }}>• Endpoint File Transfers to USB: <strong>High</strong></div>
                  <div style={{ fontSize: '11px', color: '#94a3b8', marginTop: '6px' }}>• GenAI LLM Data Leakage: <strong>Medium</strong></div>
                  <div style={{ fontSize: '11px', color: '#94a3b8', marginTop: '6px' }}>• Cloud SaaS Public Link Expositions: <strong>Low</strong></div>
                </div>
                <div style={{ background: '#0e182e', padding: '16px', borderRadius: '10px' }}>
                  <div style={{ fontWeight: '700', marginBottom: '10px' }}>Channel Threat Distribution</div>
                  <div style={{ height: '180px' }}>
                    <Doughnut data={riskChartData} options={riskChartOptions} />
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* ================= VIEW 18: INTEGRATIONS ================= */}
          {activeView === 'Integrations' && (
            <div className="card panel">
              <div className="panel-header">
                <div>
                  <div className="panel-title">System Integrations & Exports</div>
                  <div className="panel-subtitle">Active integrations with SIEM loggers, SaaS APIs, and local agents</div>
                </div>
              </div>
              <div className="grid-3">
                <div style={{ background: '#0e182e', padding: '16px', borderRadius: '10px', border: '1px solid #1e2c4a' }}>
                  <div style={{ fontWeight: '700', color: 'white' }}>SIEM Log Exporter</div>
                  <div style={{ fontSize: '10px', color: '#38bdf8', marginTop: '4px' }}>dlp_events.jsonl</div>
                  <div style={{ fontSize: '9px', color: '#4ade80', marginTop: '8px' }}>● ACTIVE (JSONL File Stream)</div>
                </div>
                <div style={{ background: '#0e182e', padding: '16px', borderRadius: '10px', border: '1px solid #1e2c4a' }}>
                  <div style={{ fontWeight: '700', color: 'white' }}>Google Workspace API</div>
                  <div style={{ fontSize: '10px', color: '#38bdf8', marginTop: '4px' }}>Drive v3 Permissions API</div>
                  <div style={{ fontSize: '9px', color: '#4ade80', marginTop: '8px' }}>● ACTIVE (Real-time Remediation)</div>
                </div>
                <div style={{ background: '#0e182e', padding: '16px', borderRadius: '10px', border: '1px solid #1e2c4a' }}>
                  <div style={{ fontWeight: '700', color: 'white' }}>Rust Endpoint Agent</div>
                  <div style={{ fontSize: '10px', color: '#38bdf8', marginTop: '4px' }}>Windows Native Service</div>
                  <div style={{ fontSize: '9px', color: '#4ade80', marginTop: '8px' }}>● ACTIVE (SQLite Policy Cache)</div>
                </div>
              </div>
            </div>
          )}

          {/* ================= VIEW 19: SETTINGS ================= */}
          {activeView === 'Settings' && (
            <div className="card test-card" style={{ maxWidth: '600px' }}>
              <div className="panel-title" style={{ marginBottom: '14px' }}>Backend API Connection Settings</div>
              <div className="form-group">
                <label>FastAPI Backend Base URL</label>
                <input className="form-control" value={apiBase} onChange={e => setApiBase(e.target.value)} />
              </div>
              <div className="form-group">
                <label>API Key (X-API-Key Header)</label>
                <input className="form-control" value={apiKey} onChange={e => setApiKey(e.target.value)} />
              </div>
              <button className="btn btn-primary" onClick={fetchData}>
                <RefreshCw size={14} /> Test & Save Connection
              </button>
            </div>
          )}
        </section>

        {/* ================= INCIDENT DETAIL MODAL / DRAWER ================= */}
        {selectedIncident && (
          <div style={{
            position: 'fixed', top: 0, left: 0, right: 0, bottom: 0,
            background: 'rgba(0,0,0,0.75)', backdropFilter: 'blur(5px)',
            display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 999
          }}>
            <div className="card" style={{ width: '600px', maxWidth: '90%', padding: '24px' }}>
              <div className="panel-header" style={{ marginBottom: '16px' }}>
                <div>
                  <div className="panel-title" style={{ fontSize: '16px', color: '#f87171' }}>
                    Incident Evidence Details
                  </div>
                  <div className="panel-subtitle">{selectedIncident.event_type}</div>
                </div>
                <button className="icon-btn" onClick={() => setSelectedIncident(null)}><XCircle size={18} /></button>
              </div>
              <div style={{ fontSize: '11px', lineHeight: '1.6', color: '#cbd5e1' }}>
                <div><strong>Timestamp:</strong> {new Date(selectedIncident.timestamp).toLocaleString()}</div>
                <div><strong>Severity:</strong> <span className={`badge badge-${selectedIncident.severity}`}>{selectedIncident.severity}</span></div>
                <div><strong>Hostname:</strong> {selectedIncident.hostname}</div>
                <div><strong>Process Name:</strong> {selectedIncident.process_name || 'N/A'}</div>
                <div><strong>Target File / Drive:</strong> {selectedIncident.file_name || selectedIncident.source_path || selectedIncident.drive_letter || 'N/A'}</div>
                <div><strong>Rule ID:</strong> {selectedIncident.rule_id || 'N/A'}</div>
                <div><strong>Data Class:</strong> {selectedIncident.data_class || 'N/A'}</div>
                <div><strong>Action Taken:</strong> {selectedIncident.action || 'ENFORCED'}</div>
              </div>
              <div style={{ marginTop: '16px' }}>
                <div style={{ fontSize: '10px', fontWeight: '700', color: '#64748b', marginBottom: '4px' }}>Raw JSON Payload:</div>
                <div className="code-block">{JSON.stringify(selectedIncident, null, 2)}</div>
              </div>
              <div style={{ marginTop: '16px', textAlign: 'right' }}>
                <button className="btn btn-primary" onClick={() => setSelectedIncident(null)}>Close Inspector</button>
              </div>
            </div>
          </div>
        )}
      </main>
    </>
  );
}

export default App;
