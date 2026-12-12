import React, { useState } from 'react';
import { PortalTab } from '../types/telemetry';

interface PortalSupportViewProps {
  activeTab: PortalTab;
  onSelectTab: (tab: PortalTab) => void;
}

const TABS: Array<{ id: PortalTab; label: string; icon: string }> = [
  { id: 'chat-support', label: 'Chat Support', icon: 'support_agent' },
  { id: 'calendar', label: 'Calendar', icon: 'calendar_month' },
  { id: 'submit-project', label: 'Submit Project', icon: 'assignment_add' },
  { id: 'faqs', label: 'FAQs', icon: 'help' },
  { id: 'job-portal', label: 'Job Portal', icon: 'work' },
];

export function PortalSupportView({ activeTab, onSelectTab }: PortalSupportViewProps) {
  const [messages, setMessages] = useState([
    {
      sender: 'SOC Analyst Desk',
      time: '08:30',
      text: 'Welcome to SentinelView Support. Share a rule ID or PowerShell collector question for guidance.',
    },
  ]);
  const [chatInput, setChatInput] = useState('');
  const [projectTitle, setProjectTitle] = useState('');
  const [projectNotes, setProjectNotes] = useState('');
  const [projectSubmitted, setProjectSubmitted] = useState(false);
  const [appliedJobIds, setAppliedJobIds] = useState<Set<string>>(new Set());

  const handleSendChat = (e: React.FormEvent) => {
    e.preventDefault();
    if (!chatInput.trim()) return;
    const userMsg = chatInput.trim();
    setMessages((prev) => [
      ...prev,
      { sender: 'You (CORP\\m.chen)', time: 'Now', text: userMsg },
      {
        sender: 'SOC Analyst Desk',
        time: 'Now',
        text: `Logged inquiry "${userMsg}". Reference ticket #SV-4821 has been queued for the Windows endpoint engineering team.`,
      },
    ]);
    setChatInput('');
  };

  const handleProjectSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!projectTitle.trim()) return;
    setProjectSubmitted(true);
    setProjectTitle('');
    setProjectNotes('');
  };

  return (
    <div className="flex flex-col gap-gutter-md">
      {/* Tab Strip */}
      <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-sm flex flex-wrap gap-gutter-xs">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => onSelectTab(t.id)}
            className={`inline-flex items-center gap-gutter-xs px-gutter-md py-gutter-xs rounded font-label text-label-sm whitespace-nowrap transition-colors duration-state-change cursor-pointer ${
              activeTab === t.id
                ? 'bg-light-secondary text-light-on-secondary'
                : 'text-light-on-surface-variant hover:bg-light-surface-container-low hover:text-light-on-surface'
            }`}
          >
            <span className="material-symbols-outlined text-body-md" aria-hidden="true">
              {t.icon}
            </span>
            <span>{t.label}</span>
          </button>
        ))}
      </section>

      {activeTab === 'chat-support' && (
        <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-md">
          <h2 className="font-headline text-headline-md text-light-on-surface">Analyst Chat Support</h2>
          <div className="border border-light-outline-variant rounded bg-light-surface-container-low/50 p-gutter-md flex flex-col gap-gutter-sm max-h-80 overflow-y-auto">
            {messages.map((m, i) => (
              <div key={i} className="bg-light-surface-container-lowest border border-light-outline-variant rounded p-gutter-sm">
                <div className="flex items-center justify-between text-label-sm font-label text-light-on-surface-variant mb-1">
                  <span>{m.sender}</span>
                  <span className="font-mono">{m.time}</span>
                </div>
                <p className="font-body text-body-sm text-light-on-surface">{m.text}</p>
              </div>
            ))}
          </div>
          <form onSubmit={handleSendChat} className="flex gap-gutter-sm">
            <input
              type="text"
              value={chatInput}
              onChange={(e) => setChatInput(e.target.value)}
              placeholder="Ask about SV-RULE triage, collector permissions, or scan schemas..."
              className="flex-1 rounded border border-light-outline-variant px-gutter-sm py-gutter-xs font-body text-body-sm text-light-on-surface"
            />
            <button
              type="submit"
              className="px-gutter-md py-gutter-xs rounded bg-light-secondary text-light-on-secondary hover:bg-light-primary font-label text-label-sm cursor-pointer"
            >
              Send Message
            </button>
          </form>
        </section>
      )}

      {activeTab === 'calendar' && (
        <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-md">
          <h2 className="font-headline text-headline-md text-light-on-surface">Scheduled Endpoint Audit Calendar</h2>
          <div className="divide-y divide-light-outline-variant border border-light-outline-variant rounded">
            {[
              { date: '2026-12-12 09:00', title: 'Weekly Workstation Baseline Collection (WS-CORP Fleet)', owner: 'Endpoint SecOps' },
              { date: '2026-12-14 14:00', title: 'Unquoted Service Path Remediation Review', owner: 'IT Infrastructure' },
              { date: '2026-12-16 11:00', title: 'Detection Rule Tuning & False Positive Audit', owner: 'Threat Detection Eng' },
              { date: '2026-12-18 16:00', title: 'Quarterly MITRE ATT&CK Coverage Assessment', owner: 'SOC Leadership' },
            ].map((ev) => (
              <div key={ev.date} className="p-gutter-md flex flex-wrap items-center justify-between gap-gutter-sm">
                <div className="flex flex-col">
                  <span className="font-headline text-headline-sm text-light-on-surface">{ev.title}</span>
                  <span className="font-body text-body-sm text-light-on-surface-variant">{ev.owner}</span>
                </div>
                <span className="font-mono text-mono-sm tabular-nums text-light-secondary">{ev.date}</span>
              </div>
            ))}
          </div>
        </section>
      )}

      {activeTab === 'submit-project' && (
        <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-md max-w-2xl">
          <h2 className="font-headline text-headline-md text-light-on-surface">Submit Detection Rule or Audit Project</h2>
          {projectSubmitted && (
            <div className="p-gutter-sm rounded bg-light-success-container text-light-on-success-container font-body text-body-sm">
              Submission recorded for review by the SentinelView Detection Engineering team.
            </div>
          )}
          <form onSubmit={handleProjectSubmit} className="flex flex-col gap-gutter-sm">
            <input
              type="text"
              value={projectTitle}
              onChange={(e) => setProjectTitle(e.target.value)}
              placeholder="Project or custom detection rule title"
              className="rounded border border-light-outline-variant px-gutter-sm py-gutter-xs font-body text-body-sm"
            />
            <textarea
              rows={4}
              value={projectNotes}
              onChange={(e) => setProjectNotes(e.target.value)}
              placeholder="Describe target Windows artifacts, MITRE technique ID, and expected false-positive filters..."
              className="rounded border border-light-outline-variant px-gutter-sm py-gutter-xs font-body text-body-sm"
            />
            <button
              type="submit"
              className="self-start px-gutter-md py-gutter-xs rounded bg-light-secondary text-light-on-secondary hover:bg-light-primary font-label text-label-lg cursor-pointer"
            >
              Submit Proposal
            </button>
          </form>
        </section>
      )}

      {activeTab === 'faqs' && (
        <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-md">
          <h2 className="font-headline text-headline-md text-light-on-surface">Frequently Asked Questions</h2>
          <div className="flex flex-col gap-gutter-md">
            {[
              {
                q: 'Does the SentinelView collector modify Windows processes or registry keys?',
                a: 'No. SV-PS v2.4.1 is strictly read-only. It invokes Get-CimInstance, Get-AuthenticodeSignature, and Get-FileHash and writes a local JSON snapshot.',
              },
              {
                q: 'Does a Critical rule finding guarantee malware is present?',
                a: 'No. SentinelView generates explainable, rule-based investigation leads. Analysts should verify command lines, signatures, and parent lineage before taking containment steps.',
              },
              {
                q: 'Where is imported scan JSON processed?',
                a: 'All schema validation, rule correlation, and report exports execute locally inside your browser session without uploading telemetry to external servers.',
              },
            ].map((item) => (
              <div key={item.q} className="border-b border-light-outline-variant pb-gutter-md last:border-b-0">
                <h3 className="font-headline text-headline-sm text-light-on-surface">{item.q}</h3>
                <p className="font-body text-body-sm text-light-on-surface-variant mt-gutter-xs">{item.a}</p>
              </div>
            ))}
          </div>
        </section>
      )}

      {activeTab === 'job-portal' && (
        <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-md">
          <h2 className="font-headline text-headline-md text-light-on-surface">Security Engineering Job Portal</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-gutter-md">
            {[
              { id: 'job-1', title: 'Windows Detection Engineer', loc: 'Remote · Full-Time', team: 'Threat Research' },
              { id: 'job-2', title: 'SOC Incident Response Analyst (L2)', loc: 'Hybrid · Full-Time', team: 'Security Operations' },
              { id: 'job-3', title: 'Endpoint Telemetry Systems Developer', loc: 'Remote · Full-Time', team: 'Platform Engineering' },
              { id: 'job-4', title: 'DFIR Automation Specialist', loc: 'On-Site · Full-Time', team: 'Forensics' },
            ].map((job) => {
              const applied = appliedJobIds.has(job.id);
              return (
                <article key={job.id} className="border border-light-outline-variant rounded p-gutter-md flex flex-col justify-between gap-gutter-sm">
                  <div>
                    <span className="font-label text-label-sm text-light-secondary">{job.team}</span>
                    <h3 className="font-headline text-headline-sm text-light-on-surface">{job.title}</h3>
                    <span className="font-body text-body-sm text-light-on-surface-variant">{job.loc}</span>
                  </div>
                  <button
                    type="button"
                    disabled={applied}
                    onClick={() => setAppliedJobIds((prev) => new Set(prev).add(job.id))}
                    className={`self-start px-gutter-md py-gutter-xs rounded font-label text-label-sm cursor-pointer ${
                      applied
                        ? 'bg-light-success-container text-light-on-success-container cursor-default'
                        : 'bg-light-secondary text-light-on-secondary hover:bg-light-primary'
                    }`}
                  >
                    {applied ? 'Interest Submitted' : 'Apply via Portal'}
                  </button>
                </article>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
}
