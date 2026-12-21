import { useState } from "react";
import type { TouchIdStatus } from "./types";

export default function TouchIdPanel({
  status,
  vaultName,
  busy,
  enable,
  disable,
}: {
  status?: TouchIdStatus;
  vaultName: string;
  busy: boolean;
  enable: (password: string) => void;
  disable: () => void;
}) {
  const [enrolling, setEnrolling] = useState(false);
  const [password, setPassword] = useState("");
  const showForm = enrolling && status?.available && !status.enabled;

  return (
    <section className="settings-card" aria-labelledby="touch-id-unlock">
      <h2 id="touch-id-unlock">Touch ID unlock</h2>
      <p className="muted">Use Touch ID to unlock this vault on this Mac.</p>
      {!status ? (
        <p role="status">Checking Touch ID…</p>
      ) : !status.supported ? (
        <p role="status">Touch ID is unavailable in this build.</p>
      ) : showForm ? (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            if (!busy) enable(password);
            setPassword("");
            setEnrolling(false);
          }}
        >
          <label>
            Current master password
            <input
              autoFocus
              type="password"
              autoComplete="off"
              maxLength={1024}
              value={password}
              required
              disabled={busy}
              onChange={(event) => setPassword(event.target.value)}
            />
          </label>
          <p className="muted">
            Confirm your master password, then follow the macOS Touch ID prompt.
          </p>
          <div className="actions">
            <button className="primary" disabled={busy}>
              Continue with Touch ID
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                setPassword("");
                setEnrolling(false);
              }}
            >
              Cancel
            </button>
          </div>
        </form>
      ) : (
        <div className="touch-id-setting">
          <p role="status">
            {status.enabled ? "On" : "Off"} for {vaultName}
          </p>
          {status.enabled ? (
            <button type="button" disabled={busy} onClick={disable}>
              Turn off Touch ID
            </button>
          ) : status.available ? (
            <button
              className="primary"
              type="button"
              disabled={busy}
              onClick={() => setEnrolling(true)}
            >
              Set up Touch ID
            </button>
          ) : (
            <p className="muted">
              Touch ID is currently unavailable on this Mac.
            </p>
          )}
        </div>
      )}
    </section>
  );
}
