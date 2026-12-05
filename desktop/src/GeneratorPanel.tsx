import { useState } from "react";
import type { Work } from "./types";
export default function Generator({ busy, run, perform, notify }: Work) {
  const [length, setLength] = useState(20),
    [classes, setClasses] = useState({
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
    }),
    [password, setPassword] = useState("");
  return (
    <section className="panel">
      <h1>Password generator</h1>
      <p>Generate a password locally using operating-system randomness.</p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void perform(async () =>
            setPassword(
              (await run({ kind: "generate", length, ...classes })) as string,
            ),
          );
        }}
      >
        <label>
          Length
          <input
            type="number"
            min="1"
            max="1024"
            value={length}
            onChange={(e) => setLength(Number(e.target.value))}
          />
        </label>
        <div className="checkboxes">
          {(Object.keys(classes) as (keyof typeof classes)[]).map((key) => (
            <label key={key}>
              <input
                type="checkbox"
                checked={classes[key]}
                onChange={(e) =>
                  setClasses({ ...classes, [key]: e.target.checked })
                }
              />
              {key}
            </label>
          ))}
        </div>
        <button className="primary" disabled={busy}>
          Generate password
        </button>
      </form>
      {password && (
        <>
          <output className="generated" aria-label="Generated password">
            {password}
          </output>
          <button
            disabled={busy}
            onClick={() =>
              void perform(async () => {
                await run({ kind: "copy", id: null, field: "generated" });
                notify("Copied. Clears after 30 seconds if unchanged.");
              })
            }
          >
            Copy generated password
          </button>
        </>
      )}
      <p className="muted">
        Short passwords may be easier to guess. The default is 20 characters.
      </p>
    </section>
  );
}
