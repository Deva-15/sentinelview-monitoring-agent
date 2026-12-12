import { useMemo, useState } from 'react';
import { AlertFinding, AlertStatus, Severity } from '../types/telemetry';
import { getSeverityClasses, getStatusColor } from '../utils/formatters';

interface SecurityAlertsViewProps {
  alerts: AlertFinding[];
  initialSeverityFilter: Severity | 'All';
  onClearInitialFilter: () => void;
  onInspectAlert: (alert: AlertFinding) => void;
  onUpdateAlertStatus: (alertId: string, status: AlertStatus) => void;
}

export function SecurityAlertsView({
  alerts,
  initialSeverityFilter,
  onClearInitialFilter,
  onInspectAlert,
  onUpdateAlertStatus,
}: SecurityAlertsViewProps) {
  const [severityFilter, setSeverityFilter] = useState<Severity | 'All'>(initialSeverityFilter);
  const [statusFilter, setStatusFilter] = useState<'Active' | 'All' | AlertStatus>('All');
  const [search, setSearch] = useState('');

  // Sync if user navigated here from a Dashboard severity bar click
  const [lastPropFilter, setLastPropFilter] = useState<Severity | 'All'>(initialSeverityFilter);
  if (initialSeverityFilter !== lastPropFilter) {
    setLastPropFilter(initialSeverityFilter);
    setSeverityFilter(initialSeverityFilter);
  }

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return alerts.filter((a) => {
      if (severityFilter !== 'All' && a.severity !== severityFilter) return false;
      if (statusFilter === 'Active' && a.status !== 'Open' && a.status !== 'Acknowledged') return false;
      if (statusFilter !== 'All' && statusFilter !== 'Active' && a.status !== statusFilter) return false;
      if (!q) return true;
      return (
        a.ruleId.toLowerCase().includes(q) ||
        a.ruleName.toLowerCase().includes(q) ||
        a.targetLabel.toLowerCase().includes(q) ||
        a.evidence.toLowerCase().includes(q) ||
        a.mitreId.toLowerCase().includes(q)
      );
    });
  }, [alerts, severityFilter, statusFilter, search]);

  return (
    <div className="flex flex-col gap-gutter-md">
      {/* Filters */}
      <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-md flex flex-col gap-gutter-sm">
        <div className="flex flex-wrap items-center justify-between gap-gutter-sm">
          <div className="flex flex-wrap items-center gap-1 p-1 rounded bg-light-surface-container-low border border-light-outline-variant">
            {(['All', 'Critical', 'High', 'Medium', 'Low'] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => {
                  setSeverityFilter(sev);
                  onClearInitialFilter();
                }}
                className={`px-gutter-sm py-1 rounded-sm font-label text-label-sm whitespace-nowrap transition-colors duration-state-change cursor-pointer ${
                  severityFilter === sev
                    ? 'bg-light-secondary text-light-on-secondary'
                    : 'text-light-on-surface-variant hover:text-light-on-surface'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-1 p-1 rounded bg-light-surface-container-low border border-light-outline-variant">
            {(['All', 'Active', 'Open', 'Acknowledged', 'Resolved', 'False Positive'] as const).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`px-gutter-sm py-1 rounded-sm font-label text-label-sm whitespace-nowrap transition-colors duration-state-change cursor-pointer ${
                  statusFilter === st
                    ? 'bg-light-primary text-light-on-primary'
                    : 'text-light-on-surface-variant hover:text-light-on-surface'
                }`}
              >
                {st}
              </button>
            ))}
          </div>
        </div>

        <div className="relative max-w-lg">
          <span
            className="material-symbols-outlined text-body-md text-light-on-surface-variant absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          >
            search
          </span>
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search rule ID, MITRE technique, process, service, or evidence..."
            className="w-full pl-9 pr-3 py-gutter-xs rounded border border-light-outline-variant bg-light-surface-container-lowest font-body text-body-sm text-light-on-surface focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-secondary"
          />
        </div>
      </section>

      {/* Alerts Table */}
      <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md overflow-hidden">
        <div className="w-full overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-light-surface-container-low border-b border-light-outline-variant">
                <th scope="col" className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant">
                  Rule / MITRE
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant">
                  Affected Target
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant">
                  Evidence Lead
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant">
                  Severity
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant">
                  Status
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant text-right">
                  Triage Action
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-light-outline-variant">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-gutter-lg py-gutter-xl text-center">
                    <p className="font-body text-body-md text-light-on-surface">No security alerts match these filters.</p>
                    <p className="font-body text-body-sm text-light-on-surface-variant mt-gutter-xs">
                      Reset filters or enable additional detection rules to expand evaluation scope.
                    </p>
                  </td>
                </tr>
              ) : (
                filtered.map((alert) => {
                  const sevStyle = getSeverityClasses(alert.severity);
                  return (
                    <tr
                      key={alert.id}
                      onClick={() => onInspectAlert(alert)}
                      className="hover:bg-light-surface-container-low transition-colors duration-state-change cursor-pointer"
                    >
                      <td className="px-gutter-md py-gutter-sm whitespace-nowrap">
                        <div className="flex flex-col">
                          <span className="font-mono text-mono-sm font-semibold text-light-on-surface">{alert.ruleId}</span>
                          <span className="font-mono text-label-sm text-light-on-surface-variant">
                            {alert.mitreId} · {alert.mitreTactic}
                          </span>
                        </div>
                      </td>
                      <td className="px-gutter-md py-gutter-sm whitespace-nowrap">
                        <div className="flex flex-col">
                          <span className="font-mono text-mono-sm text-light-on-surface">{alert.targetLabel}</span>
                          <span className="font-label text-label-sm text-light-on-surface-variant">{alert.targetType}</span>
                        </div>
                      </td>
                      <td className="px-gutter-md py-gutter-sm max-w-md">
                        <p className="font-body text-body-sm text-light-on-surface-variant">{alert.evidence}</p>
                        {alert.analystNote && (
                          <p className="font-body text-label-sm text-light-secondary mt-0.5 truncate">
                            Note: {alert.analystNote}
                          </p>
                        )}
                      </td>
                      <td className="px-gutter-md py-gutter-sm whitespace-nowrap">
                        <span className={`inline-flex items-center px-gutter-sm py-gutter-xs rounded-sm font-label text-label-sm ${sevStyle.badge}`}>
                          {alert.severity}
                        </span>
                      </td>
                      <td className="px-gutter-md py-gutter-sm whitespace-nowrap">
                        <span className={`font-body text-body-sm ${getStatusColor(alert.status)}`}>{alert.status}</span>
                      </td>
                      <td
                        className="px-gutter-md py-gutter-sm whitespace-nowrap text-right"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div className="inline-flex items-center gap-gutter-xs">
                          {alert.status === 'Open' && (
                            <button
                              type="button"
                              onClick={() => onUpdateAlertStatus(alert.id, 'Acknowledged')}
                              className="px-gutter-sm py-1 rounded border border-light-outline-variant text-light-on-surface hover:bg-light-surface-container font-label text-label-sm cursor-pointer"
                            >
                              Acknowledge
                            </button>
                          )}
                          {alert.status !== 'Resolved' ? (
                            <button
                              type="button"
                              onClick={() => onUpdateAlertStatus(alert.id, 'Resolved')}
                              className="px-gutter-sm py-1 rounded bg-light-success text-light-on-success hover:opacity-90 font-label text-label-sm cursor-pointer"
                            >
                              Resolve
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => onUpdateAlertStatus(alert.id, 'Open')}
                              className="px-gutter-sm py-1 rounded border border-light-outline-variant text-light-on-surface-variant hover:text-light-on-surface font-label text-label-sm cursor-pointer"
                            >
                              Reopen
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
