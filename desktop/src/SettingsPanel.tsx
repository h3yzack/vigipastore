import { useState, type ReactNode } from "react";
import BrowserPanel from "./BrowserPanel";
import DevicesPanel from "./DevicesPanel";
import type { Status } from "./types";

const sections = {
  general: "General",
  devices: "Devices",
  backup: "Backup & restore",
  import: "Import",
  browser: "Browser",
} as const;
export type SettingsSection = keyof typeof sections;

export default function Settings({
  status,
  busy,
  save,
  section,
  select,
  passwordChange,
  touchId,
  backup,
  csvImport,
}: {
  status: Status;
  busy: boolean;
  save: (n: number) => void;
  section: SettingsSection;
  select: (section: SettingsSection) => void;
  passwordChange: ReactNode;
  touchId?: ReactNode;
  backup: ReactNode;
  csvImport: ReactNode;
}) {
  const [minutes, setMinutes] = useState(status.timeout / 60);
  return (
    <section className="panel">
      <h1>Settings</h1>
      <nav className="settings-navigation" aria-label="Settings sections">
        {(Object.keys(sections) as SettingsSection[])
          .filter((tab) => tab !== "browser" || status.browserAutofillSupported)
          .map((tab) => (
            <button
              key={tab}
              type="button"
              disabled={busy}
              aria-pressed={section === tab}
              onClick={() => select(tab)}
            >
              {sections[tab]}
            </button>
          ))}
      </nav>
      {section === "devices" ? (
        <DevicesPanel />
      ) : section === "backup" ? (
        backup
      ) : section === "browser" ? (
        <BrowserPanel />
      ) : section === "import" ? (
        csvImport
      ) : (
        <>
          <section className="settings-card" aria-labelledby="auto-lock">
            <h2 id="auto-lock">Auto-lock</h2>
            <p className="muted">
              Lock the vault after inactivity. The timeout applies to this
              session.
            </p>
            <form
              className="timeout-control"
              onSubmit={(event) => {
                event.preventDefault();
                if (!busy) save(minutes * 60);
              }}
            >
              <label>
                Minutes
                <input
                  type="number"
                  min="1"
                  max="60"
                  required
                  value={minutes}
                  disabled={busy}
                  onChange={(event) => setMinutes(Number(event.target.value))}
                />
              </label>
              <button disabled={busy}>Save timeout</button>
            </form>
          </section>
          {touchId}
          {passwordChange}
          <p>
            Clipboard clearing: 30 seconds, only when the copied value is
            unchanged.
          </p>
          <p>No cloud connection, telemetry or advertising.</p>
        </>
      )}
    </section>
  );
}
