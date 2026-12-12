import { useState } from 'react';
import { DetectionRule } from '../types/telemetry';
import { getSeverityClasses } from '../utils/formatters';

interface DetectionRulesViewProps {
  rules: DetectionRule[];
  ruleMatchCounts: Record<string, number>;
  onToggleRule: (ruleId: string) => void;
  onEnableAllRules: () => void;
}

export function DetectionRulesView({
  rules,
  ruleMatchCounts,
  onToggleRule,
  onEnableAllRules,
}: DetectionRulesViewProps) {
  const [targetFilter, setTargetFilter] = useState<'All' | 'Process' | 'Service'>('All');
  const [search, setSearch] = useState('');

  const enabledCount = rules.filter((r) => r.enabled).length;
  const q = search.trim().toLowerCase();

  const visibleRules = rules.filter((r) => {
    if (targetFilter !== 'All' && r.target !== targetFilter) return false;
    if (!q) return true;
    return (
      r.id.toLowerCase().includes(q) ||
      r.name.toLowerCase().includes(q) ||
      r.mitreId.toLowerCase().includes(q) ||
      r.summary.toLowerCase().includes(q)
    );
  });

  return (
    <div className="flex flex-col gap-gutter-md">
      {/* Toolbar */}
      <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-md flex flex-wrap items-center justify-between gap-gutter-sm">
        <div className="flex flex-wrap items-center gap-gutter-sm">
          <div className="flex items-center gap-1 p-1 rounded bg-light-surface-container-low border border-light-outline-variant">
            {(['All', 'Process', 'Service'] as const).map((t) => (
              <button
                key={t}
                type="button"
                onClick={() => setTargetFilter(t)}
                className={`px-gutter-sm py-1 rounded-sm font-label text-label-sm cursor-pointer transition-colors duration-state-change ${
                  targetFilter === t
                    ? 'bg-light-secondary text-light-on-secondary'
                    : 'text-light-on-surface-variant hover:text-light-on-surface'
                }`}
              >
                {t} Rules
              </button>
            ))}
          </div>
          <span className="font-mono text-mono-sm text-light-on-surface-variant tabular-nums">
            {enabledCount} / {rules.length} active
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-gutter-sm flex-1 justify-end min-w-[220px]">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search rule ID, MITRE ID, or logic..."
            className="w-full max-w-xs px-3 py-gutter-xs rounded border border-light-outline-variant bg-light-surface-container-lowest font-body text-body-sm text-light-on-surface focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-secondary"
          />
          {enabledCount < rules.length && (
            <button
              type="button"
              onClick={onEnableAllRules}
              className="px-gutter-sm py-gutter-xs rounded border border-light-outline-variant text-light-secondary hover:bg-light-surface-container-low font-label text-label-sm whitespace-nowrap cursor-pointer"
            >
              Enable All
            </button>
          )}
        </div>
      </section>

      {/* Rule Cards List */}
      <section className="grid grid-cols-1 gap-gutter-sm">
        {visibleRules.map((rule) => {
          const sev = getSeverityClasses(rule.severity);
          const matches = ruleMatchCounts[rule.id] ?? 0;
          return (
            <article
              key={rule.id}
              className={`bg-light-surface-container-lowest border rounded-md p-gutter-lg flex flex-col lg:flex-row lg:items-start justify-between gap-gutter-md transition-colors duration-state-change ${
                rule.enabled ? 'border-light-outline-variant' : 'border-light-outline-variant/60 opacity-75'
              }`}
            >
              <div className="flex flex-col gap-gutter-xs flex-1 min-w-0">
                <div className="flex flex-wrap items-center gap-gutter-sm">
                  <span className="font-mono text-mono-md font-semibold text-light-on-surface">{rule.id}</span>
                  <span className={`px-gutter-sm py-0.5 rounded-sm font-label text-label-sm ${sev.badge}`}>
                    {rule.severity}
                  </span>
                  <span className="font-mono text-mono-sm text-light-on-surface-variant">
                    {rule.target} · {rule.mitreId} ({rule.mitreTactic})
                  </span>
                  {matches > 0 && (
                    <span className="font-mono text-mono-sm text-light-error font-semibold tabular-nums">
                      · {matches} match{matches === 1 ? '' : 'es'} on current scan
                    </span>
                  )}
                </div>

                <h2 className="font-headline text-headline-sm text-light-on-surface">{rule.name}</h2>
                <p className="font-body text-body-sm text-light-on-surface-variant">{rule.summary}</p>
                <p className="font-body text-label-sm text-light-on-surface-variant">
                  <strong className="text-light-on-surface">Analyst Rationale:</strong> {rule.rationale}
                </p>
              </div>

              <div className="flex items-center gap-gutter-sm shrink-0">
                <button
                  type="button"
                  role="switch"
                  aria-checked={rule.enabled}
                  onClick={() => onToggleRule(rule.id)}
                  className={`inline-flex items-center gap-gutter-xs px-gutter-md py-gutter-xs rounded border font-label text-label-sm transition-colors duration-state-change cursor-pointer ${
                    rule.enabled
                      ? 'bg-light-success-container text-light-on-success-container border-light-success/40'
                      : 'bg-light-surface-container-low text-light-on-surface-variant border-light-outline-variant'
                  }`}
                >
                  <span className="material-symbols-outlined text-body-md" aria-hidden="true">
                    {rule.enabled ? 'toggle_on' : 'toggle_off'}
                  </span>
                  <span>{rule.enabled ? 'Enabled' : 'Disabled'}</span>
                </button>
              </div>
            </article>
          );
        })}
      </section>
    </div>
  );
}
