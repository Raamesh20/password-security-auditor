import { UploadSimple } from '@phosphor-icons/react';
import { useRef, useState } from 'react';
import { api } from '../api';

interface Props {
  onStart: (csv: string, checkBreaches: boolean, isSample: boolean) => Promise<void>;
}

const MAX_BYTES = 5 * 1024 * 1024;

export function Import({ onStart }: Props) {
  const input = useRef<HTMLInputElement>(null);
  const [checkBreaches, setCheckBreaches] = useState(true);
  const [busy, setBusy] = useState(false);
  const [over, setOver] = useState(false);
  const [error, setError] = useState('');

  const run = async (load: () => Promise<string>, isSample: boolean) => {
    setBusy(true);
    setError('');
    try {
      await onStart(await load(), checkBreaches, isSample);
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : 'The file could not be read.');
      setBusy(false);
    }
  };

  const open = (file: File | undefined) => {
    if (!file || busy) return;
    if (file.size > MAX_BYTES) setError('The file is larger than 5 MB.');
    else void run(() => file.text(), false);
  };

  return (
    <div className="import">
      <div>
        <h1>If one site leaks your password, what falls next?</h1>
        <p className="lead">
          Export your saved passwords as a CSV file and open it here. The audit runs on this computer
          and nothing is saved.
        </p>
        <ol className="howto">
          <li><b>Chrome or Edge:</b> Settings, Password Manager, Export passwords</li>
          <li><b>Firefox:</b> Passwords, menu, Export passwords</li>
          <li><b>Bitwarden:</b> Tools, Export vault, CSV</li>
        </ol>
        <p className="note">The exported file is not encrypted. Delete it when you finish.</p>
      </div>
      <div>
        <div
          className={`drop${over ? ' over' : ''}`}
          onDragOver={(event) => { event.preventDefault(); setOver(true); }}
          onDragLeave={() => setOver(false)}
          onDrop={(event) => {
            event.preventDefault();
            setOver(false);
            open(event.dataTransfer.files[0]);
          }}
        >
          <UploadSimple size={34} aria-hidden />
          <p>{busy ? 'Checking accounts' : 'Drop your CSV file here'}</p>
          <button className="primary" disabled={busy} onClick={() => input.current?.click()}>
            Choose file
          </button>
          <input
            ref={input} type="file" accept=".csv,text/csv" hidden
            onChange={(event) => {
              open(event.target.files?.[0]);
              event.target.value = '';
            }}
          />
          <button className="plain" disabled={busy} onClick={() => void run(api.sample, true)}>
            Try fictional accounts
          </button>
        </div>
        <label className="tick">
          <input
            type="checkbox" checked={checkBreaches}
            onChange={(event) => setCheckBreaches(event.target.checked)}
          />
          <span>
            Check for known leaks
            <small>Sends 5 characters of each password's hash to Have I Been Pwned, never the password.</small>
          </span>
        </label>
        <p className="error" role="alert">{error}</p>
      </div>
    </div>
  );
}
