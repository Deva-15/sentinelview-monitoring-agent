import { useState } from 'react';
import { MITRE_ATTACK_MATRIX } from '../data/rulesAndMitre';
import { AlertFinding, DetectionRule, Severity } from '../types/telemetry';
import { getSeverityClasses } from '../utils/formatters';

interface MitreAttackViewProps {
  alerts: AlertFinding[];
  rules: DetectionRule[];
  onInspectAlert: (alert: AlertFinding) => void;
}

const SEV_RANK: Record<Severity, number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
  Informational: 4,
};

export function MitreAttackView({ alerts, rules, onInspectAlert }: MitreAttackViewProps) {
  const [selectedTechId, setSelectedTechId] = useState<string>('T1036.005');

  const activeAlerts = alerts.filter((a) => a.status === 'Open' || a.status === 'Acknowledged');

  const getTechAlerts = (techId: string) => activeAlerts.filter((a) => a.mitreId === techId);
  const getTechRules = (techId: string) => rules.filter((r) => r.mitreId === techId);

  const selectedAlerts = getTechAlerts(selectedTechId);
  const selectedRules = getTechRules(selectedTechId);
  const selectedTechMeta = MITRE_ATTACK_MATRIX.flatMap((c) =>
    c.techniques.map((t) => ({ ...t, tactic: c.tactic, tacticId: c.tacticId }))
  ).find((t) => t.id === selectedTechId);

  return (
    <div className="flex flex-col gap-gutter-lg">
      {/* Matrix Grid */}
      <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-md">
        <header className="flex flex-wrap items-center justify-between gap-gutter-sm">
          <div>
            <h2 className="font-headline text-headline-md text-light-on-surface">
              Enterprise Windows ATT&amp;CK Coverage Matrix
            </h2>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Click any technique cell to view linked SentinelView rules and active investigation leads.
            </p>
          </div>
          <span className="font-mono text-mono-sm text-light-on-surface-variant">
            {activeAlerts.length} active findings mapped
          </span>
        </header>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-gutter-md items-start">
          {MITRE_ATTACK_MATRIX.map((col) => (
            <div key={col.tacticId} className="flex flex-col gap-gutter-xs">
              <div className="bg-light-primary text-light-on-primary rounded p-gutter-sm">
                <span className="font-mono text-label-sm text-light-secondary-container block">{col.tacticId}</span>
                <span className="font-headline text-headline-sm">{col.tactic}</span>
              </div>

              {col.techniques.map((tech) => {
                const techAlerts = getTechAlerts(tech.id);
                const topSev = techAlerts
                  .slice()
                  .sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity])[0]?.severity;
                const isSelected = selectedTechId === tech.id;

                return (
                  <button
                    key={tech.id}
                    type="button"
                    onClick={() => setSelectedTechId(tech.id)}
                    className={`p-gutter-sm rounded border text-left flex flex-col gap-gutter-xs transition-colors duration-state-change cursor-pointer ${
                      isSelected
                        ? 'border-light-secondary ring-2 ring-light-secondary/30 bg-light-surface-container-low'
                        : techAlerts.length > 0
                        ? 'border-light-error/50 bg-light-error-container/25 hover:bg-light-error-container/40'
                        : 'border-light-outline-variant bg-light-surface-container-lowest hover:bg-light-surface-container-low'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-gutter-xs">
                      <span className="font-mono text-mono-sm font-semibold text-light-on-surface">{tech.id}</span>
                      {topSev ? (
                        <span
                          className={`px-1.5 py-0.5 rounded-sm font-label text-label-sm ${
                            getSeverityClasses(topSev).badge
                          }`}
                        >
                          {techAlerts.length}
                        </span>
                      ) : (
                        <span className="font-mono text-label-sm text-light-on-surface-variant">0</span>
                      )}
                    </div>
                    <span className="font-body text-body-sm text-light-on-surface leading-snug">{tech.name}</span>
                  </button>
                );
              })}
            </div>
          ))}
        </div>
      </section>

      {/* Selected Technique Detail Panel */}
      {selectedTechMeta && (
        <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-md">
          <header className="border-b border-light-outline-variant pb-gutter-sm flex flex-wrap items-center justify-between gap-gutter-sm">
            <div>
              <span className="font-mono text-mono-sm text-light-secondary">
                {selectedTechMeta.tacticId} · {selectedTechMeta.tactic}
              </span>
              <h3 className="font-headline text-headline-md text-light-on-surface">
                {selectedTechMeta.id} — {selectedTechMeta.name}
              </h3>
            </div>
            <span className="font-mono text-mono-sm text-light-on-surface-variant">
              {selectedRules.length} mapped rule(s) · {selectedAlerts.length} active lead(s)
            </span>
          </header>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-gutter-md">
            <div className="flex flex-col gap-gutter-xs">
              <h4 className="font-label text-label-lg text-light-on-surface">Mapped Detection Rules</h4>
              {selectedRules.map((r) => (
                <div key={r.id} className="border border-light-outline-variant rounded p-gutter-md flex flex-col gap-gutter-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-mono-sm font-semibold text-light-on-surface">{r.id}</span>
                    <span className="font-label text-label-sm text-light-on-surface-variant">
                      {r.enabled ? 'Enabled' : 'Disabled'}
                    </span>
                  </div>
                  <span className="font-headline text-headline-sm text-light-on-surface">{r.name}</span>
                  <p className="font-body text-body-sm text-light-on-surface-variant">{r.summary}</p>
                </div>
              ))}
            </div>

            <div className="flex flex-col gap-gutter-xs">
              <h4 className="font-label text-label-lg text-light-on-surface">Active Findings on Current Scan</h4>
              {selectedAlerts.length === 0 ? (
                <div className="border border-light-outline-variant rounded p-gutter-md bg-light-surface-container-low/40 font-body text-body-sm text-light-on-surface-variant">
                  No active leads observed for {selectedTechMeta.id} in the current endpoint snapshot.
                </div>
              ) : (
                selectedAlerts.map((al) => (
                  <button
                    key={al.id}
                    type="button"
                    onClick={() => onInspectAlert(al)}
                    className="border border-light-outline-variant hover:border-light-secondary rounded p-gutter-md text-left flex flex-col gap-gutter-xs transition-colors duration-state-change cursor-pointer"
                  >
                    <div className="flex items-center justify-between gap-gutter-sm">
                      <span className="font-mono text-mono-sm font-semibold text-light-on-surface">
                        {al.targetLabel}
                      </span>
                      <span
                        className={`px-gutter-sm py-0.5 rounded-sm font-label text-label-sm ${
                          getSeverityClasses(al.severity).badge
                        }`}
                      >
                        {al.severity}
                      </span>
                    </div>
                    <p className="font-body text-body-sm text-light-on-surface-variant">{al.evidence}</p>
                  </button>
                ))
              )}
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
