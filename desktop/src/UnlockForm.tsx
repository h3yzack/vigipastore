import Shield from "./Shield";
import { useState } from "react";
import type { Status } from "./types";
export default function Unlock({
  status,
  busy,
  onSubmit,
  onRecover,
}: {
  status: Status;
  busy: boolean;
  onSubmit: (password: string, confirmation: string) => void;
  onRecover: () => void;
}) {
  const [password, setPassword] = useState(""),
    [confirmation, setConfirmation] = useState("");
  return (
    <section className="welcome">
      <span className="welcome-icon">
        <Shield />
      </span>
      <h1>{status.exists ? "Unlock your vault" : "Welcome to VigiPastore"}</h1>
      <p>Your passwords stay on this device. No account or server is needed.</p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          onSubmit(password, confirmation);
          setPassword("");
          setConfirmation("");
        }}
      >
        <label>
          Master password
          <input
            autoFocus
            type="password"
            autoComplete="off"
            required
            maxLength={1024}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </label>
        {!status.exists && (
          <>
            <label>
              Confirm master password
              <input
                type="password"
                autoComplete="off"
                required
                maxLength={1024}
                value={confirmation}
                onChange={(e) => setConfirmation(e.target.value)}
              />
            </label>
            <p className="muted">
              There is no password reset. Keep an encrypted backup and remember
              its password.
            </p>
            {!status.creationEnabled && (
              <p>
                New vault creation is disabled until device benchmarks are
                approved. You can restore an existing backup.
              </p>
            )}
          </>
        )}
        <button
          className="primary"
          disabled={busy || (!status.exists && !status.creationEnabled)}
        >
          {busy
            ? "Please wait…"
            : status.exists
              ? "Unlock vault"
              : "Create test vault"}
        </button>
      </form>
      <button className="link" disabled={busy} onClick={onRecover}>
        Restore vault from backup
      </button>
    </section>
  );
}
