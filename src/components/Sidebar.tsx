import { useState } from 'react';
import { NavRoute, PortalTab } from '../types/telemetry';

interface SidebarProps {
  activeRoute: NavRoute;
  activePortalTab: PortalTab;
  openAlertsCount: number;
  onNavigate: (route: NavRoute) => void;
  onNavigatePortal: (tab: PortalTab) => void;
}

const MONITORING_NAV: Array<{ id: NavRoute; label: string; icon: string }> = [
  { id: 'home', label: 'Home', icon: 'home' },
  { id: 'dashboard', label: 'Dashboard', icon: 'dashboard' },
  { id: 'process-tree', label: 'Process Tree', icon: 'account_tree' },
  { id: 'process-inventory', label: 'Process Inventory', icon: 'memory' },
  { id: 'startup-services', label: 'Startup Services', icon: 'settings_applications' },
];

const DETECTION_NAV: Array<{ id: NavRoute; label: string; icon: string; showBadge?: boolean }> = [
  { id: 'security-alerts', label: 'Security Alerts', icon: 'notifications_active', showBadge: true },
  { id: 'detection-rules', label: 'Detection Rules', icon: 'rule' },
  { id: 'agent-import', label: 'Agent & Import', icon: 'upload_file' },
  { id: 'detection-reports', label: 'Detection Reports', icon: 'summarize' },
  { id: 'scan-history', label: 'Scan History', icon: 'history' },
  { id: 'allowlist-blocklist', label: 'Allowlist / Blocklist', icon: 'verified_user' },
  { id: 'mitre-attack', label: 'MITRE ATT&CK', icon: 'grid_view' },
];

const PORTAL_LINKS: Array<{ id: PortalTab; label: string; colSpan2?: boolean }> = [
  { id: 'chat-support', label: 'Chat Support' },
  { id: 'calendar', label: 'Calendar' },
  { id: 'submit-project', label: 'Submit Project' },
  { id: 'faqs', label: 'FAQs' },
  { id: 'job-portal', label: 'Job Portal', colSpan2: true },
];

export function Sidebar({
  activeRoute,
  activePortalTab,
  openAlertsCount,
  onNavigate,
  onNavigatePortal,
}: SidebarProps) {
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleSelectRoute = (route: NavRoute) => {
    onNavigate(route);
    setMobileOpen(false);
  };

  const handleSelectPortal = (tab: PortalTab) => {
    onNavigatePortal(tab);
    setMobileOpen(false);
  };

  return (
    <aside className="w-full lg:w-64 shrink-0 bg-light-primary text-light-on-primary flex flex-col justify-between border-b lg:border-b-0 lg:border-r border-light-primary-container lg:min-h-screen">
      <div className="p-gutter-md flex flex-col gap-gutter-md">
        {/* Brand / Logo */}
        <div className="flex items-center justify-between gap-gutter-sm">
          <button
            type="button"
            onClick={() => handleSelectRoute('home')}
            className="flex items-center gap-gutter-sm text-left text-light-on-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-secondary-container rounded cursor-pointer"
          >
            <span className="inline-flex items-center justify-center w-9 h-9 rounded bg-light-primary-container text-light-secondary-container shrink-0">
              <span className="material-symbols-outlined text-headline-md" aria-hidden="true">
                shield_lock
              </span>
            </span>
            <div className="flex flex-col">
              <span className="font-headline text-headline-sm text-light-on-primary">SentinelView</span>
              <span className="font-label text-label-sm text-light-on-primary-container">Threat Monitor</span>
            </div>
          </button>

          <button
            type="button"
            aria-label="Toggle navigation menu"
            aria-expanded={mobileOpen}
            onClick={() => setMobileOpen((prev) => !prev)}
            className="lg:hidden inline-flex items-center justify-center p-gutter-sm rounded text-light-on-primary hover:bg-light-primary-container focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-secondary-container cursor-pointer"
          >
            <span className="material-symbols-outlined text-headline-md" aria-hidden="true">
              {mobileOpen ? 'close' : 'menu'}
            </span>
          </button>
        </div>

        {/* Primary Navigation */}
        <nav
          aria-label="Primary Navigation"
          className={`${mobileOpen ? 'flex' : 'hidden'} lg:flex flex-col gap-gutter-xs`}
        >
          <p className="font-label text-label-sm uppercase text-light-on-primary-container px-gutter-sm pt-gutter-xs pb-gutter-xs">
            Monitoring
          </p>
          {MONITORING_NAV.map((item) => {
            const isActive = activeRoute === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={isActive ? 'page' : undefined}
                onClick={() => handleSelectRoute(item.id)}
                className={`w-full flex items-center gap-gutter-sm px-gutter-sm py-gutter-xs rounded text-left transition-colors duration-state-change whitespace-nowrap cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-secondary-container ${
                  isActive
                    ? 'bg-light-secondary text-light-on-secondary'
                    : 'text-light-on-primary-container hover:bg-light-primary-container hover:text-light-on-primary'
                }`}
              >
                <span className="material-symbols-outlined text-headline-sm shrink-0" aria-hidden="true">
                  {item.icon}
                </span>
                <span className={isActive ? 'font-label text-label-lg' : 'font-body text-body-sm'}>
                  {item.label}
                </span>
              </button>
            );
          })}

          <p className="font-label text-label-sm uppercase text-light-on-primary-container px-gutter-sm pt-gutter-md pb-gutter-xs">
            Detection &amp; Response
          </p>
          {DETECTION_NAV.map((item) => {
            const isActive = activeRoute === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={isActive ? 'page' : undefined}
                onClick={() => handleSelectRoute(item.id)}
                className={`w-full flex items-center justify-between gap-gutter-sm px-gutter-sm py-gutter-xs rounded text-left transition-colors duration-state-change whitespace-nowrap cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-secondary-container ${
                  isActive
                    ? 'bg-light-secondary text-light-on-secondary'
                    : 'text-light-on-primary-container hover:bg-light-primary-container hover:text-light-on-primary'
                }`}
              >
                <span className="flex items-center gap-gutter-sm min-w-0">
                  <span className="material-symbols-outlined text-headline-sm shrink-0" aria-hidden="true">
                    {item.icon}
                  </span>
                  <span className={isActive ? 'font-label text-label-lg truncate' : 'font-body text-body-sm truncate'}>
                    {item.label}
                  </span>
                </span>
                {item.showBadge && (
                  <span
                    role="status"
                    aria-label={`${openAlertsCount} active alerts`}
                    className={`inline-flex items-center justify-center min-w-[22px] px-gutter-sm py-gutter-xs rounded-full tabular-nums ${
                      openAlertsCount > 0
                        ? 'bg-light-error text-light-on-error'
                        : 'bg-light-success text-light-on-success'
                    }`}
                  >
                    <span className="font-label text-label-sm">{openAlertsCount}</span>
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      {/* Preserved Portal & Support Links */}
      <div
        className={`${
          mobileOpen ? 'flex' : 'hidden'
        } lg:flex flex-col gap-gutter-xs p-gutter-md border-t border-light-primary-container`}
      >
        <p className="font-label text-label-sm uppercase text-light-on-primary-container px-gutter-sm pb-gutter-xs">
          Portal &amp; Support
        </p>
        <div className="grid grid-cols-2 gap-gutter-xs">
          {PORTAL_LINKS.map((link) => {
            const isPortalActive = activeRoute === 'portal-support' && activePortalTab === link.id;
            return (
              <button
                key={link.id}
                type="button"
                onClick={() => handleSelectPortal(link.id)}
                className={`${
                  link.colSpan2 ? 'col-span-2' : ''
                } px-gutter-sm py-gutter-xs rounded text-left font-body text-body-sm transition-colors duration-state-change cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-secondary-container ${
                  isPortalActive
                    ? 'bg-light-secondary text-light-on-secondary font-medium'
                    : 'text-light-on-primary-container hover:bg-light-primary-container hover:text-light-on-primary'
                }`}
              >
                {link.label}
              </button>
            );
          })}
        </div>
      </div>
    </aside>
  );
}
