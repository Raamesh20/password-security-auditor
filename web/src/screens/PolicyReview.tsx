import { CheckCircle, DownloadSimple, XCircle } from '@phosphor-icons/react';
import { useEffect, useState } from 'react';
import { api, isDemo, PRESETS, saveHtml } from '../api';
import type { Policy, PolicyResult } from '../types';

const NUMBERS = [
  ['min_length', 'Minimum length', 1, 128],
  ['max_length', 'Maximum length', 1, 1000],
  ['expiry_days', 'Expires after days (0 for never)', 0, 3650],
  ['failed_attempt_limit', 'Failed attempts allowed (0 for no limit)', 0, 100000],
] as const;
const SWITCHES = [
  ['mfa_required', 'A second factor is always required'],
  ['composition_rules', 'Requires capitals, numbers or symbols'],
  ['blocklist', 'Rejects common and leaked passwords'],
  ['hints', 'Shows password hints'],
  ['security_questions', 'Uses security questions'],
  ['allows_paste', 'Allows paste in password fields'],
  ['allows_all_characters', 'Accepts spaces and Unicode'],
  ['checks_whole_password', 'Checks the whole password, never cut short'],
] as const;
const STORAGE = [
  ['argon2id', 'Argon2id'], ['bcrypt', 'bcrypt'], ['scrypt', 'scrypt'], ['pbkdf2', 'PBKDF2'],
  ['sha256', 'SHA-256'], ['sha1', 'SHA-1'], ['md5', 'MD5'], ['ntlm', 'NTLM'], ['plaintext', 'Plain text'],
];

export function PolicyReview() {
  const [policy, setPolicy] = useState<Policy>(PRESETS[0]!.policy);
  const [organisation, setOrganisation] = useState('');
  const [result, setResult] = useState<PolicyResult | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    api.policy(policy, controller.signal).then(
      (data) => {
        if (controller.signal.aborted) return;
        setResult(data);
        setError('');
      },
      (problem: Error) => !controller.signal.aborted && setError(problem.message),
    );
    return () => controller.abort();
  }, [policy]);

  const download = async () => {
    try {
      saveHtml(await api.policyReport(policy, organisation), 'password-policy-review.html');
    } catch (problem) {
      setError((problem as Error).message);
    }
  };
  const findings = [...(result?.findings ?? [])].sort(
    (a, b) => Number(a.passed) - Number(b.passed) || a.level.localeCompare(b.level),
  );

  return (
    <>
      <h1>Does your password policy hold up?</h1>
      <p className="lead">Compare a company's rules with the current NIST guideline, SP 800-63B-4.</p>
      <div className="split policy">
        <section>
          <div className="actions" role="group" aria-label="Start from an example">
            {PRESETS.map((preset) => (
              <button key={preset.name} onClick={() => setPolicy(preset.policy)}
                aria-pressed={JSON.stringify(preset.policy) === JSON.stringify(policy)}>
                {preset.name}
              </button>
            ))}
          </div>
          {isDemo && <p className="note">The demo compares these three examples. The installed app lets you edit every rule.</p>}
          <fieldset className="rules" disabled={isDemo}>
            <legend className="hide">Policy rules</legend>
            {NUMBERS.map(([key, label, min, max]) => (
              <label className="field" key={key}>{label}
                <input type="number" min={min} max={max} value={policy[key]}
                  onChange={(e) => {
                    const value = Math.trunc(Number(e.target.value));
                    setPolicy({ ...policy, [key]: Math.min(max, Math.max(0, value)) });
                  }} />
              </label>
            ))}
            <label className="field">Passwords stored with
              <select value={policy.storage} onChange={(e) => setPolicy({ ...policy, storage: e.target.value })}>
                {STORAGE.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
              </select>
            </label>
            {SWITCHES.map(([key, label]) => (
              <label className="tick" key={key}>
                <input type="checkbox" checked={policy[key]} onChange={(e) => setPolicy({ ...policy, [key]: e.target.checked })} />
                <span>{label}</span>
              </label>
            ))}
          </fieldset>
        </section>
        <section>
          {result && (
            <>
              <h2 aria-live="polite">{result.passed} of {result.total} checks met</h2>
              <ul className="findings">
                {findings.map((finding) => (
                  <li key={finding.id} className={finding.passed ? 'pass' : 'fail'}>
                    {finding.passed ? <CheckCircle size={22} weight="fill" aria-label="Met" />
                      : <XCircle size={22} weight="fill" aria-label="Not met" />}
                    <div>
                      <b>{finding.title}</b>
                      {!finding.passed && <p>{finding.why} {finding.fix}</p>}
                      <small>{finding.level === 'SHALL' ? 'Required' : 'Recommended'}, section {finding.section}</small>
                    </div>
                  </li>
                ))}
              </ul>
              <div className="entry">
                {!isDemo && (
                  <label className="field">Organisation name for the report
                    <input type="text" maxLength={100} value={organisation} onChange={(e) => setOrganisation(e.target.value)} />
                  </label>
                )}
                <button onClick={() => void download()}><DownloadSimple size={18} aria-hidden /> Download report</button>
              </div>
              <p className="note">
                A self-review aid, not a certification. <a href={result.source} target="_blank" rel="noreferrer">Read the guideline</a>
              </p>
            </>
          )}
          <p className="error" role="alert">{error}</p>
        </section>
      </div>
    </>
  );
}
