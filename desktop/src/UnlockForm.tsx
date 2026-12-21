import Shield from "./Shield";
import { useState } from "react";
import type { Status } from "./types";
export default function Unlock({
  status,
  vaultName = "My vault",
  busy,
  onSubmit,
  onRecover,
  onTouchId,
}: {
  status: Status;
  vaultName?: string;
  busy: boolean;
  onSubmit: (password: string, confirmation: string) => void;
  onRecover: () => void;
  onTouchId?: () => void;
}) {
  const [password, setPassword] = useState(""),
    [confirmation, setConfirmation] = useState("");
  return (
    <section className="welcome">
      <span className="welcome-icon">
        <Shield />
      </span>
      <h1>
        {status.exists
          ? vaultName === "My vault"
            ? "Unlock your vault"
            : `Unlock ${vaultName}`
          : "Welcome to VigiPastore"}
      </h1>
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
                New vault creation is disabled in this build. You can restore an
                existing backup.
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
              : "Create vault"}
        </button>
      </form>
      {status.exists && onTouchId && (
        <button
          className="touch-id-unlock"
          type="button"
          disabled={busy}
          onClick={() => {
            setPassword("");
            onTouchId();
          }}
        >
          Unlock with Touch ID
        </button>
      )}
      <button className="link" disabled={busy} onClick={onRecover}>
        Restore vault from backup
      </button>
    </section>
  );
}
