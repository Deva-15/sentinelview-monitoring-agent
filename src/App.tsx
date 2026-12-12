import { useEffect, useMemo, useState } from 'react';
import { ForensicDrawer, InspectorTarget } from './components/ForensicDrawer';
import { ImportScanModal } from './components/ImportScanModal';
import { Sidebar } from './components/Sidebar';
import { TopHeader } from './components/TopHeader';
import {
  buildSampleElevatedScan,
  COLLECTOR_SCRIPT_PS1,
  DEFAULT_ALERT_OVERRIDES,
  DEMO_BASELINE_SCAN,
  INITIAL_SCAN_HISTORY,
} from './data/baselineData';
import { DEFAULT_ALLOW_BLOCK_LIST, DEFAULT_DETECTION_RULES } from './data/rulesAndMitre';
import { evaluateScanTelemetry } from './engine/detectionEngine';
import {
  AlertFinding,
  AlertOverride,
  AlertStatus,
  AllowBlockEntry,
  DetectionRule,
  NavRoute,
  PortalTab,
  ProcessRecord,
  ScanSnapshot,
  ServiceRecord,
  Severity,
} from './types/telemetry';
import { triggerFileDownload } from './utils/formatters';
import { AgentImportView } from './views/AgentImportView';
import { AllowBlockView } from './views/AllowBlockView';
import { DashboardView } from './views/DashboardView';
import { DetectionReportsView } from './views/DetectionReportsView';
import { DetectionRulesView } from './views/DetectionRulesView';
import { HomeView } from './views/HomeView';
import { MitreAttackView } from './views/MitreAttackView';
import { PortalSupportView } from './views/PortalSupportView';
import { ProcessInventoryView } from './views/ProcessInventoryView';
import { ProcessTreeView } from './views/ProcessTreeView';
import { ScanHistoryView } from './views/ScanHistoryView';
import { SecurityAlertsView } from './views/SecurityAlertsView';
import { StartupServicesView } from './views/StartupServicesView';

const STORAGE_KEYS = {
  rules: 'sentinelview_rules_v1',
  allowBlock: 'sentinelview_allowblock_v1',
  overrides: 'sentinelview_overrides_v1',
};

function readJsonStorage<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export default function App() {
  const [activeRoute, setActiveRoute] = useState<NavRoute>('dashboard');
  const [activePortalTab, setActivePortalTab] = useState<PortalTab>('chat-support');
  const [scanHistory, setScanHistory] = useState<ScanSnapshot[]>(INITIAL_SCAN_HISTORY);
  const [activeScanId, setActiveScanId] = useState<string>(DEMO_BASELINE_SCAN.id);
  const [rules, setRules] = useState<DetectionRule[]>(() =>
    readJsonStorage(STORAGE_KEYS.rules, DEFAULT_DETECTION_RULES)
  );
  const [allowBlockList, setAllowBlockList] = useState<AllowBlockEntry[]>(() =>
    readJsonStorage(STORAGE_KEYS.allowBlock, DEFAULT_ALLOW_BLOCK_LIST)
  );
  const [alertOverrides, setAlertOverrides] = useState<Record<string, AlertOverride>>(() =>
    readJsonStorage(STORAGE_KEYS.overrides, DEFAULT_ALERT_OVERRIDES)
  );

  const [importModalOpen, setImportModalOpen] = useState(false);
  const [inspectorTarget, setInspectorTarget] = useState<InspectorTarget | null>(null);
  const [focusedPid, setFocusedPid] = useState<number | null>(null);
  const [alertSeverityFilter, setAlertSeverityFilter] = useState<Severity | 'All'>('All');
  const [toast, setToast] = useState<string | null>(null);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.rules, JSON.stringify(rules));
    } catch {
      // ignore quota issues
    }
  }, [rules]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.allowBlock, JSON.stringify(allowBlockList));
    } catch {
      // ignore quota issues
    }
  }, [allowBlockList]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.overrides, JSON.stringify(alertOverrides));
    } catch {
      // ignore quota issues
    }
  }, [alertOverrides]);

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((curr) => (curr === msg ? null : curr)), 3200);
  };

  const activeScan = useMemo(
    () => scanHistory.find((s) => s.id === activeScanId) ?? DEMO_BASELINE_SCAN,
    [scanHistory, activeScanId]
  );

  const telemetry = useMemo(
    () => evaluateScanTelemetry(activeScan, rules, allowBlockList, alertOverrides),
    [activeScan, rules, allowBlockList, alertOverrides]
  );

  // Keep open alert inspector synced if status changes
  const syncedInspectorTarget: InspectorTarget | null = useMemo(() => {
    if (!inspectorTarget) return null;
    if (inspectorTarget.kind === 'alert') {
      const updated = telemetry.alerts.find((a) => a.id === inspectorTarget.alert.id);
      return updated ? { kind: 'alert', alert: updated } : null;
    }
    return inspectorTarget;
  }, [inspectorTarget, telemetry.alerts]);

  const handleNavigate = (route: NavRoute, options?: { severityFilter?: Severity }) => {
    if (options?.severityFilter) {
      setAlertSeverityFilter(options.severityFilter);
    }
    setActiveRoute(route);
  };

  const handleNavigatePortal = (tab: PortalTab) => {
    setActivePortalTab(tab);
    setActiveRoute('portal-support');
  };

  const handleDownloadCollector = () => {
    triggerFileDownload('SentinelView-Collector.ps1', COLLECTOR_SCRIPT_PS1, 'text/plain;charset=utf-8');
    showToast('Downloaded read-only PowerShell collector (SentinelView-Collector.ps1).');
  };

  const handleDownloadSampleJson = () => {
    const sample = buildSampleElevatedScan();
    const payload = {
      schemaVersion: '2.4',
      collectorVersion: sample.collectorVersion,
      timestamp: sample.timestamp,
      system: sample.system,
      processes: sample.processes,
      services: sample.services,
    };
    triggerFileDownload(
      `SentinelView-Sample-${sample.system.hostname}.json`,
      JSON.stringify(payload, null, 2),
      'application/json'
    );
    showToast('Downloaded sample SentinelView JSON scan (WS-FIN-019).');
  };

  const handleScanImported = (snapshot: ScanSnapshot) => {
    setScanHistory((prev) => [...prev, snapshot]);
    setActiveScanId(snapshot.id);
    showToast(`Loaded verified scan from ${snapshot.system.hostname} (${snapshot.processes.length} processes).`);
  };

  const handleLoadSampleElevated = () => {
    const sample = buildSampleElevatedScan();
    setScanHistory((prev) => [...prev, sample]);
    setActiveScanId(sample.id);
    setActiveRoute('dashboard');
    showToast(`Loaded sample elevated incident scan (${sample.system.hostname}).`);
  };

  const handleResetBaseline = () => {
    setActiveScanId(DEMO_BASELINE_SCAN.id);
    showToast('Restored Demo Baseline (WS-CORP-042).');
  };

  const handleUpdateAlertStatus = (alertId: string, status: AlertStatus, analystNote?: string) => {
    setAlertOverrides((prev) => ({
      ...prev,
      [alertId]: {
        status,
        analystNote: analystNote !== undefined ? analystNote : prev[alertId]?.analystNote,
      },
    }));
  };

  const handleToggleRule = (ruleId: string) => {
    setRules((prev) => prev.map((r) => (r.id === ruleId ? { ...r, enabled: !r.enabled } : r)));
  };

  const handleEnableAllRules = () => {
    setRules((prev) => prev.map((r) => ({ ...r, enabled: true })));
  };

  const handleAddIndicator = (
    listType: 'Allowlist' | 'Blocklist',
    indicatorType: 'Path' | 'SHA-256 Hash' | 'Signer' | 'Process Name',
    value: string,
    reason: string
  ) => {
    const newEntry: AllowBlockEntry = {
      id: `ab-${Date.now()}`,
      listType,
      indicatorType,
      value,
      reason,
      addedBy: activeScan.system.username,
      addedAt: new Date().toISOString().replace('T', ' ').slice(0, 19),
    };
    setAllowBlockList((prev) => [newEntry, ...prev]);
    showToast(`Added ${indicatorType} to ${listType}.`);
  };

  const handleRemoveIndicator = (id: string) => {
    setAllowBlockList((prev) => prev.filter((e) => e.id !== id));
    showToast('Removed indicator from policy list.');
  };

  const handleInspectAlert = (alert: AlertFinding) => {
    setInspectorTarget({ kind: 'alert', alert });
  };

  const handleInspectProcess = (proc: ProcessRecord) => {
    const parent = activeScan.processes.find((p) => p.pid === proc.ppid);
    const relatedAlerts = telemetry.alerts.filter((a) => a.targetPid === proc.pid);
    setInspectorTarget({ kind: 'process', process: proc, parent, relatedAlerts });
  };

  const handleInspectService = (service: ServiceRecord) => {
    const relatedAlerts = telemetry.alerts.filter((a) => a.targetServiceName === service.name);
    setInspectorTarget({ kind: 'service', service, relatedAlerts });
  };

  const handleJumpToProcessTree = (pid: number) => {
    setFocusedPid(pid);
    setActiveRoute('process-tree');
  };

  return (
    <div className="min-h-screen flex flex-col lg:flex-row bg-light-surface text-light-on-surface">
      <Sidebar
        activeRoute={activeRoute}
        activePortalTab={activePortalTab}
        openAlertsCount={telemetry.openAlertsCount}
        onNavigate={(route) => handleNavigate(route)}
        onNavigatePortal={handleNavigatePortal}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <TopHeader
          activeRoute={activeRoute}
          scan={activeScan}
          onDownloadCollector={handleDownloadCollector}
          onOpenImportModal={() => setImportModalOpen(true)}
        />

        <main className="flex-1 p-gutter-lg max-w-[1440px] w-full mx-auto flex flex-col gap-gutter-lg">
          {toast && (
            <div
              role="status"
              className="no-print bg-light-primary text-light-on-primary rounded-md px-gutter-md py-gutter-sm flex items-center justify-between gap-gutter-sm"
            >
              <span className="font-body text-body-sm">{toast}</span>
              <button
                type="button"
                aria-label="Dismiss message"
                onClick={() => setToast(null)}
                className="text-light-on-primary-container hover:text-light-on-primary cursor-pointer"
              >
                <span className="material-symbols-outlined text-body-md" aria-hidden="true">
                  close
                </span>
              </button>
            </div>
          )}

          {activeRoute === 'home' && (
            <HomeView
              scan={activeScan}
              telemetry={telemetry}
              onNavigate={(route) => handleNavigate(route)}
              onOpenImportModal={() => setImportModalOpen(true)}
              onDownloadCollector={handleDownloadCollector}
              onLoadSampleElevated={handleLoadSampleElevated}
              onResetBaseline={handleResetBaseline}
            />
          )}

          {activeRoute === 'dashboard' && (
            <DashboardView
              scan={activeScan}
              telemetry={telemetry}
              scanHistory={scanHistory}
              onNavigate={handleNavigate}
              onInspectAlert={handleInspectAlert}
            />
          )}

          {activeRoute === 'process-tree' && (
            <ProcessTreeView
              processes={activeScan.processes}
              telemetry={telemetry}
              focusedPid={focusedPid}
              onInspectProcess={handleInspectProcess}
            />
          )}

          {activeRoute === 'process-inventory' && (
            <ProcessInventoryView
              processes={activeScan.processes}
              telemetry={telemetry}
              onInspectProcess={handleInspectProcess}
            />
          )}

          {activeRoute === 'startup-services' && (
            <StartupServicesView
              services={activeScan.services}
              telemetry={telemetry}
              onInspectService={handleInspectService}
            />
          )}

          {activeRoute === 'security-alerts' && (
            <SecurityAlertsView
              alerts={telemetry.alerts}
              initialSeverityFilter={alertSeverityFilter}
              onClearInitialFilter={() => setAlertSeverityFilter('All')}
              onInspectAlert={handleInspectAlert}
              onUpdateAlertStatus={handleUpdateAlertStatus}
            />
          )}

          {activeRoute === 'detection-rules' && (
            <DetectionRulesView
              rules={rules}
              ruleMatchCounts={telemetry.ruleMatchCounts}
              onToggleRule={handleToggleRule}
              onEnableAllRules={handleEnableAllRules}
            />
          )}

          {activeRoute === 'agent-import' && (
            <AgentImportView
              currentScan={activeScan}
              onScanImported={handleScanImported}
              onDownloadCollector={handleDownloadCollector}
              onDownloadSampleJson={handleDownloadSampleJson}
              onLoadSampleElevated={handleLoadSampleElevated}
              onResetBaseline={handleResetBaseline}
            />
          )}

          {activeRoute === 'detection-reports' && (
            <DetectionReportsView scan={activeScan} telemetry={telemetry} />
          )}

          {activeRoute === 'scan-history' && (
            <ScanHistoryView
              history={scanHistory}
              activeScanId={activeScan.id}
              rules={rules}
              allowBlockList={allowBlockList}
              onSelectScan={(id) => {
                setActiveScanId(id);
                setActiveRoute('dashboard');
                showToast('Loaded historical endpoint snapshot.');
              }}
              onOpenImportModal={() => setImportModalOpen(true)}
            />
          )}

          {activeRoute === 'allowlist-blocklist' && (
            <AllowBlockView
              entries={allowBlockList}
              onAddEntry={handleAddIndicator}
              onRemoveEntry={handleRemoveIndicator}
            />
          )}

          {activeRoute === 'mitre-attack' && (
            <MitreAttackView
              alerts={telemetry.alerts}
              rules={rules}
              onInspectAlert={handleInspectAlert}
            />
          )}

          {activeRoute === 'portal-support' && (
            <PortalSupportView activeTab={activePortalTab} onSelectTab={setActivePortalTab} />
          )}
        </main>
      </div>

      <ImportScanModal
        open={importModalOpen}
        onClose={() => setImportModalOpen(false)}
        onScanImported={handleScanImported}
        onLoadSampleElevated={handleLoadSampleElevated}
        onDownloadSampleJson={handleDownloadSampleJson}
      />

      <ForensicDrawer
        target={syncedInspectorTarget}
        onClose={() => setInspectorTarget(null)}
        onUpdateAlertStatus={handleUpdateAlertStatus}
        onAddIndicator={handleAddIndicator}
        onJumpToProcessTree={handleJumpToProcessTree}
      />
    </div>
  );
}
