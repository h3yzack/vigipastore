import { useState } from "react";
import type { Status } from "./types";
export default function Settings({
  status,
  busy,
  save,
}: {
  status: Status;
  busy: boolean;
  save: (n: number) => void;
}) {
  const [minutes, setMinutes] = useState(status.timeout / 60);
  return (
    <section className="panel">
      <h1>Settings</h1>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          save(minutes * 60);
        }}
      >
        <label>
          Auto-lock after minutes of inactivity
          <input
            type="number"
            min="1"
            max="60"
            value={minutes}
            onChange={(e) => setMinutes(Number(e.target.value))}
          />
        </label>
        <button disabled={busy}>Save timeout</button>
      </form>
      <p>
        Clipboard clearing: 30 seconds, only when the copied value is unchanged.
      </p>
      <p>
        Settings apply to this application session. The default is five minutes
        on restart.
      </p>
      <p>No cloud connection, telemetry or advertising.</p>
    </section>
  );
}
