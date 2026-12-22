import { useState } from "react";
import type { Work } from "./types";

const generatorModes = ["Password", "Passphrase"] as const;

export default function Generator({ busy, run, perform, notify }: Work) {
  const [mode, setMode] = useState<(typeof generatorModes)[number]>("Password"),
    [length, setLength] = useState(20),
    [classes, setClasses] = useState({
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
    }),
    [wordCount, setWordCount] = useState("6"),
    [separator, setSeparator] = useState("-"),
    [generated, setGenerated] = useState("");
  const passphrase = mode === "Passphrase";
  const item = mode.toLowerCase();
  return (
    <section className="panel">
      <h1>Password generator</h1>
      <p>
        {passphrase
          ? "Generate a passphrase locally using randomly selected words."
          : "Generate a password locally using operating-system randomness."}
      </p>
      <div className="generator-modes" role="group" aria-label="Generator type">
        {generatorModes.map((option) => (
          <button
            key={option}
            type="button"
            aria-pressed={mode === option}
            disabled={busy}
            onClick={() => {
              if (mode === option) return;
              setMode(option);
              setGenerated("");
            }}
          >
            {option}
          </button>
        ))}
      </div>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setGenerated("");
          void perform(async () =>
            setGenerated(
              (await run(
                passphrase
                  ? {
                      kind: "generate_passphrase",
                      word_count: Number(wordCount),
                      separator,
                    }
                  : { kind: "generate", length, ...classes },
              )) as string,
            ),
          );
        }}
      >
        {passphrase ? (
          <div className="passphrase-options">
            <label>
              Word count
              <input
                type="number"
                min="4"
                max="10"
                required
                disabled={busy}
                value={wordCount}
                onChange={(e) => {
                  setWordCount(e.target.value);
                  setGenerated("");
                }}
              />
            </label>
            <label>
              Separator
              <select
                value={separator}
                disabled={busy}
                onChange={(e) => {
                  setSeparator(e.target.value);
                  setGenerated("");
                }}
              >
                <option value="-">Hyphen (-)</option>
                <option value=" ">Space</option>
                <option value=".">Period (.)</option>
                <option value="_">Underscore (_)</option>
              </select>
            </label>
          </div>
        ) : (
          <>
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
          </>
        )}
        <button className="primary" disabled={busy}>
          Generate {item}
        </button>
      </form>
      {generated && (
        <>
          <output
            className={
              passphrase ? "generated generated-passphrase" : "generated"
            }
            aria-label={`Generated ${item}`}
          >
            {generated}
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
            Copy generated {item}
          </button>
        </>
      )}
      <p className="muted">
        {passphrase
          ? "Choose at least six words when the site allows it."
          : "Short passwords may be easier to guess. The default is 20 characters."}
      </p>
    </section>
  );
}
