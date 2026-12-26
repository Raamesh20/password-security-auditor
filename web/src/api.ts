import type { Audit, CheckResult, GenerateOptions, Policy, PolicyResult } from './types';

export const isDemo = import.meta.env.MODE === 'demo';

async function post(path: string, body: unknown, signal?: AbortSignal): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal,
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    throw new Error('The audit service is not running. Start it with "pwaudit serve".');
  }
  if (!response.ok) {
    const detail = await response.json().catch(() => null);
    throw new Error(detail?.error ?? 'Something went wrong. Try again.');
  }
  return response;
}

const json = async <T>(path: string, body: unknown, signal?: AbortSignal): Promise<T> =>
  (await post(path, body, signal)).json();

export const demoData = () => import('./demo/data.json').then((module) => module.default);

export const PRESETS: { name: string; policy: Policy }[] = [
  {
    name: 'Old style',
    policy: {
      min_length: 8, max_length: 64, mfa_required: false, composition_rules: true, expiry_days: 90,
      blocklist: false, hints: false, security_questions: false, allows_paste: true,
      allows_all_characters: true, checks_whole_password: true, failed_attempt_limit: 0, storage: 'md5',
    },
  },
  {
    name: 'Partly updated',
    policy: {
      min_length: 12, max_length: 64, mfa_required: true, composition_rules: true, expiry_days: 0,
      blocklist: false, hints: false, security_questions: false, allows_paste: true,
      allows_all_characters: true, checks_whole_password: true, failed_attempt_limit: 10, storage: 'bcrypt',
    },
  },
  {
    name: 'Meets NIST',
    policy: {
      min_length: 15, max_length: 64, mfa_required: false, composition_rules: false, expiry_days: 0,
      blocklist: true, hints: false, security_questions: false, allows_paste: true,
      allows_all_characters: true, checks_whole_password: true, failed_attempt_limit: 10, storage: 'argon2id',
    },
  },
];

const presetIndex = (policy: Policy) =>
  Math.max(0, PRESETS.findIndex((p) => JSON.stringify(p.policy) === JSON.stringify(policy)));

export const api = {
  async sample(): Promise<string> {
    if (isDemo) return '';
    const response = await fetch('/api/sample');
    if (!response.ok) throw new Error('The sample could not be loaded.');
    return response.text();
  },
  async audit(csv: string, checkBreaches: boolean): Promise<Audit> {
    if (isDemo) return (await demoData()).audit as Audit;
    return json('/api/audit', { csv, check_breaches: checkBreaches });
  },
  async auditReport(csv: string, checkBreaches: boolean): Promise<string> {
    if (isDemo) return (await demoData()).auditReport;
    return (await post('/api/audit/report', { csv, check_breaches: checkBreaches })).text();
  },
  async check(
    password: string, checkBreaches: boolean, cards: number, signal?: AbortSignal,
  ): Promise<CheckResult> {
    if (isDemo) {
      const found = (await demoData()).checks.find((c) => c.password === password);
      if (!found) throw new Error('The demo only checks its example passwords.');
      return found.byCards[String(cards) as '1'] as CheckResult;
    }
    return json('/api/check', { password, check_breaches: checkBreaches, cards }, signal);
  },
  generate: (options: GenerateOptions) =>
    json<{ value: string; bits: number }>('/api/generate', options),
  async policy(policy: Policy, signal?: AbortSignal): Promise<PolicyResult> {
    if (isDemo) return (await demoData()).policies[presetIndex(policy)] as PolicyResult;
    return json('/api/policy', policy, signal);
  },
  async policyReport(policy: Policy, organisation: string): Promise<string> {
    if (isDemo) return (await demoData()).policyReports[presetIndex(policy)]!;
    return (await post('/api/policy/report', { policy, organisation })).text();
  },
};

export function saveHtml(html: string, filename: string): void {
  const url = URL.createObjectURL(new Blob([html], { type: 'text/html' }));
  const link = Object.assign(document.createElement('a'), { href: url, download: filename });
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
