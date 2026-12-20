import { useState } from "react";

type PasswordChange = {
  currentPassword: string;
  newPassword: string;
  confirmation: string;
};

export default function MasterPasswordForm({
  busy,
  change,
}: {
  busy: boolean;
  change: (passwords: PasswordChange) => void;
}) {
  const [expanded, setExpanded] = useState(true);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");

  function clear() {
    setCurrentPassword("");
    setNewPassword("");
    setConfirmation("");
  }

  return (
    <section className="settings-card" aria-labelledby="change-password">
      <h2 id="change-password">Change master password</h2>
      <p className="muted">Choose a new password for this vault.</p>
      {expanded ? (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            if (busy) return;
            change({ currentPassword, newPassword, confirmation });
            clear();
          }}
        >
          <label>
            Current master password
            <input
              type="password"
              autoComplete="off"
              required
              maxLength={1024}
              disabled={busy}
              value={currentPassword}
              onChange={(event) => setCurrentPassword(event.target.value)}
            />
          </label>
          <label>
            New master password
            <input
              type="password"
              autoComplete="off"
              required
              maxLength={1024}
              disabled={busy}
              value={newPassword}
              onChange={(event) => setNewPassword(event.target.value)}
            />
          </label>
          <label>
            Confirm new master password
            <input
              type="password"
              autoComplete="off"
              required
              maxLength={1024}
              disabled={busy}
              value={confirmation}
              onChange={(event) => setConfirmation(event.target.value)}
            />
          </label>
          <p className="settings-note">
            Existing encrypted backups still use the master password they were
            created with.
          </p>
          <div className="actions">
            <button className="primary" disabled={busy}>
              Change master password
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                clear();
                setExpanded(false);
              }}
            >
              Cancel
            </button>
          </div>
        </form>
      ) : (
        <button type="button" disabled={busy} onClick={() => setExpanded(true)}>
          Change master password
        </button>
      )}
    </section>
  );
}
