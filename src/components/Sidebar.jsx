import Icon from "./Icon.jsx";

const navigationSections = [
  { title: "Security", items: [{ label: "Dashboard", icon: "layout-dashboard" }] },
  {
    title: "Protection",
    items: [
      { label: "Endpoints", icon: "monitor" },
      { label: "GenAI / LLM Guard", icon: "brain-circuit" },
      { label: "Email DLP", icon: "mail" },
      { label: "USB & Removable Media", icon: "usb" },
      { label: "Cloud / CASB", icon: "cloud" },
      { label: "Mobile / Android", icon: "smartphone" },
    ],
  },
  {
    title: "Data Security",
    items: [
      { label: "Data Discovery", icon: "database" },
      { label: "Data Classification", icon: "scan-search" },
      { label: "Data Lineage", icon: "git-branch" },
      { label: "OCR", icon: "file-key" },
    ],
  },
  {
    title: "Policy",
    items: [
      { label: "Policies", icon: "shield-check" },
      { label: "Compliance", icon: "lock-keyhole" },
    ],
  },
  { title: "Incidents", items: [{ label: "Incidents", icon: "alert-triangle" }] },
  {
    title: "Intelligence",
    items: [
      { label: "UEBA", icon: "users" },
      { label: "Risk Analytics", icon: "activity" },
    ],
  },
  {
    title: "Administration",
    items: [
      { label: "Integrations", icon: "network" },
      { label: "Settings", icon: "settings" },
    ],
  },
];

export default function Sidebar({ activeModule, onNavigate, onClose, open }) {
  return (
    <>
      {open && <button className="sidebar-backdrop" aria-label="Close navigation" onClick={onClose} />}
      <aside className={`sidebar${open ? " open" : ""}`} id="sidebar">
        <div className="brand">
          <div className="logo"><Icon name="shield" /></div>
          <div>
            <div className="brand-name">AepttasShield</div>
            <div className="brand-sub">Enterprise DLP</div>
          </div>
        </div>
        {navigationSections.map((section) => (
          <div key={section.title}>
            <div className="section-title">{section.title}</div>
            {section.items.map((item) => (
              <button
                className={`nav-item${activeModule === item.label ? " active" : ""}`}
                key={item.label}
                onClick={() => onNavigate(item.label)}
                type="button"
                aria-current={activeModule === item.label ? "page" : undefined}
              >
                <Icon name={item.icon} />
                {item.label}
              </button>
            ))}
          </div>
        ))}
        <div className="status-box">
          <div className="status">
            <span className="status-dot" />
            <div>
              <div className="status-title">Agent Network</div>
              <div className="status-text">All systems operational</div>
            </div>
          </div>
        </div>
      </aside>
    </>
  );
}
