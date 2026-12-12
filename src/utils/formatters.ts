import { AlertStatus, Severity } from '../types/telemetry';

export function getSeverityClasses(severity: Severity): {
  badge: string;
  bar: string;
  text: string;
} {
  switch (severity) {
    case 'Critical':
      return {
        badge: 'bg-light-error-container text-light-on-error-container',
        bar: 'bg-light-error',
        text: 'text-light-error',
      };
    case 'High':
      return {
        badge: 'bg-light-high-container text-light-on-high-container',
        bar: 'bg-light-high',
        text: 'text-light-high',
      };
    case 'Medium':
      return {
        badge: 'bg-light-warning-container text-light-on-warning-container',
        bar: 'bg-light-warning',
        text: 'text-light-warning',
      };
    case 'Low':
      return {
        badge: 'bg-light-surface-container text-light-on-secondary-container',
        bar: 'bg-light-secondary',
        text: 'text-light-secondary',
      };
    case 'Informational':
    default:
      return {
        badge: 'bg-light-surface-variant text-light-on-surface-variant',
        bar: 'bg-light-outline',
        text: 'text-light-on-surface-variant',
      };
  }
}

export function getStatusColor(status: AlertStatus): string {
  switch (status) {
    case 'Open':
      return 'text-light-error font-semibold';
    case 'Acknowledged':
      return 'text-light-warning font-semibold';
    case 'Resolved':
      return 'text-light-success font-semibold';
    case 'False Positive':
      return 'text-light-on-surface-variant';
  }
}

export function triggerFileDownload(filename: string, content: string, mimeType = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
