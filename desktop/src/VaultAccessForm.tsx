import { useState } from "react";

export function VaultPasswordPrompt({
  name,
  current,
  busy,
  cancel,
  chooseAnother,
  unlock,
  touchUnlock,
}: {
  name: string;
  current?: string;
  busy: boolean;
  cancel: () => void;
  chooseAnother: () => void;
  unlock: (password: string) => void;
  touchUnlock?: () => void;
}) {
  const [password, setPassword] = useState("");
  return (
    <section className="panel">
      <button
        className="restore-back"
        disabled={busy}
        onClick={current ? cancel : chooseAnother}
      >
        {current ? "← Cancel switch" : "← Choose another vault"}
      </button>
      <h1>Unlock {name}</h1>
      {current && (
        <p>
          {current} will lock when you{" "}
          {touchUnlock
            ? "start unlocking this vault."
            : "submit this password."}
        </p>
      )}
      <section className="card">
        <form
          onSubmit={(event) => {
            event.preventDefault();
            const value = password;
            setPassword("");
            unlock(value);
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
              onChange={(event) => setPassword(event.target.value)}
            />
          </label>
          <button className="primary" disabled={busy}>
            Unlock vault
          </button>
        </form>
        {touchUnlock && (
          <button
            className="touch-id-unlock"
            type="button"
            disabled={busy}
            onClick={() => {
              setPassword("");
              touchUnlock();
            }}
          >
            Unlock with Touch ID
          </button>
        )}
      </section>
    </section>
  );
}

export function VaultNameForm({
  restore = false,
  busy,
  cancel,
  save,
}: {
  restore?: boolean;
  busy: boolean;
  cancel: () => void;
  save: (name: string, password: string, confirmation: string) => void;
}) {
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [error, setError] = useState("");
  return (
    <section className="panel">
      <button className="restore-back" disabled={busy} onClick={cancel}>
        ← Back
      </button>
      <h1>{restore ? "Restore as a new vault" : "Create a vault"}</h1>
      <section className="card">
        {restore && (
          <p>
            The vault you’re using will lock when you restore into a new vault.
          </p>
        )}
        <form
          onSubmit={(event) => {
            event.preventDefault();
            if (!name.trim() || password !== confirmation) {
              setError(
                !name.trim()
                  ? "Enter a vault name."
                  : "The master passwords do not match.",
              );
              return;
            }
            setError("");
            const secret = password;
            const repeated = confirmation;
            setPassword("");
            setConfirmation("");
            save(name.trim(), secret, repeated);
          }}
        >
          {error && <p role="alert">{error}</p>}
          <label>
            Vault name
            <input
              autoFocus
              required
              maxLength={64}
              value={name}
              onChange={(event) => setName(event.target.value)}
            />
          </label>
          <label>
            New vault master password
            <input
              type="password"
              autoComplete="off"
              required
              maxLength={1024}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
          </label>
          <label>
            Confirm new vault master password
            <input
              type="password"
              autoComplete="off"
              required
              maxLength={1024}
              value={confirmation}
              onChange={(event) => setConfirmation(event.target.value)}
            />
          </label>
          <button className="primary" disabled={busy}>
            {restore ? "Restore and open vault" : "Create vault"}
          </button>
        </form>
      </section>
    </section>
  );
}
