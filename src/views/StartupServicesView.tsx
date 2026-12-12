import { useMemo, useState } from 'react';
import { EvaluatedTelemetry, ServiceRecord } from '../types/telemetry';

interface StartupServicesViewProps {
  services: ServiceRecord[];
  telemetry: EvaluatedTelemetry;
  onInspectService: (service: ServiceRecord) => void;
}

type ServiceFilter = 'all' | 'flagged' | 'running' | 'auto' | 'stopped';

export function StartupServicesView({
  services,
  telemetry,
  onInspectService,
}: StartupServicesViewProps) {
  const [filter, setFilter] = useState<ServiceFilter>('all');
  const [search, setSearch] = useState('');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = services.filter((s) => {
      const isFlagged = telemetry.serviceStats.flaggedServiceNames.has(s.name);
      if (filter === 'flagged' && !isFlagged) return false;
      if (filter === 'running' && s.state !== 'Running') return false;
      if (filter === 'stopped' && s.state === 'Running') return false;
      if (filter === 'auto' && s.startMode !== 'Auto' && s.startMode !== 'Auto (Delayed)') return false;

      if (!q) return true;
      return (
        s.name.toLowerCase().includes(q) ||
        s.displayName.toLowerCase().includes(q) ||
        s.binaryPath.toLowerCase().includes(q) ||
        s.account.toLowerCase().includes(q)
      );
    });

    // Always bubble flagged services to top
    list.sort((a, b) => {
      const fa = telemetry.serviceStats.flaggedServiceNames.has(a.name) ? 0 : 1;
      const fb = telemetry.serviceStats.flaggedServiceNames.has(b.name) ? 0 : 1;
      if (fa !== fb) return fa - fb;
      return a.name.localeCompare(b.name);
    });

    return list;
  }, [services, telemetry, filter, search]);

  return (
    <div className="flex flex-col gap-gutter-md">
      {/* Compact Service Summary Strip */}
      <section className="grid grid-cols-2 lg:grid-cols-4 gap-gutter-md">
        <div className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-md flex flex-col gap-gutter-xs">
          <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Running Services</span>
          <span className="font-headline text-headline-lg tabular-nums text-light-success">
            {telemetry.serviceStats.running}
          </span>
        </div>
        <div className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-md flex flex-col gap-gutter-xs">
          <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Stopped Services</span>
          <span className="font-headline text-headline-lg tabular-nums text-light-on-surface">
            {telemetry.serviceStats.stopped}
          </span>
        </div>
        <div className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-md flex flex-col gap-gutter-xs">
          <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Auto-Start Posture</span>
          <span className="font-headline text-headline-lg tabular-nums text-light-secondary">
            {telemetry.serviceStats.autoStart}
          </span>
        </div>
        <div className="bg-light-warning-container border border-light-outline-variant rounded-md p-gutter-md flex flex-col gap-gutter-xs">
          <span className="font-label text-label-sm uppercase text-light-on-warning-container">
            Writable / Config Leads
          </span>
          <span className="font-headline text-headline-lg tabular-nums text-light-on-warning-container">
            {telemetry.serviceStats.writableFlagged}
          </span>
        </div>
      </section>

      {/* Filter Toolbar */}
      <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-md flex flex-wrap items-center justify-between gap-gutter-sm">
        <div className="flex flex-wrap items-center gap-1 p-1 rounded bg-light-surface-container-low border border-light-outline-variant">
          {(
            [
              { id: 'all', label: `All (${telemetry.serviceStats.total})` },
              { id: 'flagged', label: `Flagged (${telemetry.serviceStats.writableFlagged})` },
              { id: 'running', label: `Running (${telemetry.serviceStats.running})` },
              { id: 'auto', label: `Auto-Start (${telemetry.serviceStats.autoStart})` },
              { id: 'stopped', label: `Stopped (${telemetry.serviceStats.stopped})` },
            ] as Array<{ id: ServiceFilter; label: string }>
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilter(tab.id)}
              className={`px-gutter-sm py-1 rounded-sm font-label text-label-sm whitespace-nowrap transition-colors duration-state-change cursor-pointer ${
                filter === tab.id
                  ? 'bg-light-secondary text-light-on-secondary'
                  : 'text-light-on-surface-variant hover:text-light-on-surface'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative flex-1 min-w-[220px] max-w-md">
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
            placeholder="Search service name, display name, binary path..."
            className="w-full pl-9 pr-3 py-gutter-xs rounded border border-light-outline-variant bg-light-surface-container-lowest font-body text-body-sm text-light-on-surface focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-secondary"
          />
        </div>
      </section>

      {/* Services Table */}
      <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md overflow-hidden">
        <div className="w-full overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-light-surface-container-low border-b border-light-outline-variant">
                <th scope="col" className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant">
                  Service
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant">
                  State
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant">
                  Start Mode
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant">
                  Log On Account
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant">
                  Binary Path
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant">
                  Audit Finding
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-light-outline-variant">
              {filtered.map((svc) => {
                const isFlagged = telemetry.serviceStats.flaggedServiceNames.has(svc.name);
                return (
                  <tr
                    key={svc.name}
                    onClick={() => onInspectService(svc)}
                    className={`hover:bg-light-surface-container-low transition-colors duration-state-change cursor-pointer ${
                      isFlagged ? 'bg-light-warning-container/25' : ''
                    }`}
                  >
                    <td className="px-gutter-md py-gutter-sm whitespace-nowrap">
                      <div className="flex flex-col">
                        <span className="font-mono text-mono-sm font-semibold text-light-on-surface">{svc.name}</span>
                        <span className="font-body text-label-sm text-light-on-surface-variant">{svc.displayName}</span>
                      </div>
                    </td>
                    <td className="px-gutter-md py-gutter-sm whitespace-nowrap">
                      <span
                        className={`font-body text-body-sm ${
                          svc.state === 'Running' ? 'text-light-success font-medium' : 'text-light-on-surface-variant'
                        }`}
                      >
                        {svc.state}
                      </span>
                    </td>
                    <td className="px-gutter-md py-gutter-sm whitespace-nowrap font-body text-body-sm text-light-on-surface">
                      {svc.startMode}
                    </td>
                    <td className="px-gutter-md py-gutter-sm whitespace-nowrap font-mono text-mono-sm text-light-on-surface-variant">
                      {svc.account}
                    </td>
                    <td className="px-gutter-md py-gutter-sm max-w-xs">
                      <span className="font-mono text-mono-sm text-light-on-surface-variant block truncate" title={svc.binaryPath}>
                        {svc.binaryPath}
                      </span>
                    </td>
                    <td className="px-gutter-md py-gutter-sm whitespace-nowrap">
                      {svc.pathWritableByUsers ? (
                        <span className="inline-flex items-center px-gutter-sm py-gutter-xs rounded-sm bg-light-high-container text-light-on-high-container font-label text-label-sm">
                          Writable Path
                        </span>
                      ) : svc.unquotedPath ? (
                        <span className="inline-flex items-center px-gutter-sm py-gutter-xs rounded-sm bg-light-warning-container text-light-on-warning-container font-label text-label-sm">
                          Unquoted Path
                        </span>
                      ) : isFlagged ? (
                        <span className="inline-flex items-center px-gutter-sm py-gutter-xs rounded-sm bg-light-warning-container text-light-on-warning-container font-label text-label-sm">
                          Unsigned / Config Lead
                        </span>
                      ) : (
                        <span className="font-body text-body-sm text-light-success">Compliant</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
