import { useEffect, useState } from "react";
import { browserRequest } from "./api";

type State = {
  available: boolean;
  connected?: boolean;
  accepting?: boolean;
  code?: string | null;
};

const errors: Record<string, string> = {
  BrowserSetupFailed:
    "Couldn’t register the Chrome connection. Check that VigiPastore is installed and try again.",
  BrowserSaveFailed: "Couldn’t save the Chrome connection. Try again.",
  BrowserRequestExpired:
    "The Chrome connection request expired. Start setup again.",
  BrowserAlreadyConnected:
    "Disconnect the existing Chrome connection before setting up another profile.",
  Locked: "Unlock your vault to set up Chrome autofill.",
};

export default function BrowserPanel() {
  const [state, setState] = useState<State>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (busy) return;
    let mounted = true;
    let timer: number;
    const update = async () => {
      try {
        const value = (await browserRequest("status")) as State;
        if (mounted) setState(value);
      } catch {
        if (mounted) setState(undefined);
      }
      if (mounted) timer = window.setTimeout(() => void update(), 800);
    };
    void update();
    return () => {
      mounted = false;
      window.clearTimeout(timer);
    };
  }, [busy]);

  const action = async (
    kind: "setup" | "approve" | "cancel" | "disconnect",
  ) => {
    setBusy(true);
    setError("");
    try {
      setState((await browserRequest(kind, state?.code ?? undefined)) as State);
    } catch (failure) {
      setError(errors[String(failure)] ?? "Chrome autofill is unavailable.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="browser-settings" aria-label="Browser">
      <section className="card">
        <h2>Chrome autofill</h2>
        <p className="muted">
          Fill a saved login when you select it in the VigiPastore extension.
          The desktop vault must be unlocked.
        </p>
        {error && <p role="alert">{error}</p>}
        {!state ? (
          <p role="status">Checking Chrome autofill…</p>
        ) : !state.available ? (
          <p role="status">Chrome autofill is unavailable in this build.</p>
        ) : state.connected ? (
          <div className="browser-connection">
            <div>
              <strong>Chrome</strong>
              <p className="muted">Connected on this computer</p>
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={() => void action("disconnect")}
            >
              Disconnect
            </button>
          </div>
        ) : state.accepting ? (
          <>
            <p role="status">
              Open the extension in Chrome and select Connect to VigiPastore.
            </p>
            {!state.code && (
              <button
                type="button"
                disabled={busy}
                onClick={() => void action("cancel")}
              >
                Cancel setup
              </button>
            )}
          </>
        ) : (
          <>
            <p>Chrome autofill is off.</p>
            <button
              className="primary"
              type="button"
              disabled={busy}
              onClick={() => void action("setup")}
            >
              Set up Chrome autofill
            </button>
          </>
        )}
      </section>
      {state?.code && (
        <section className="card" aria-labelledby="browser-approval">
          <h2 id="browser-approval">Connect to Chrome?</h2>
          <p>
            Confirm that this code matches the one in the VigiPastore extension.
          </p>
          <output
            className="browser-connection-code"
            aria-label="Connection code"
          >
            {state.code}
          </output>
          <div className="actions">
            <button
              className="primary"
              type="button"
              disabled={busy}
              onClick={() => void action("approve")}
            >
              Approve connection
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => void action("cancel")}
            >
              Cancel
            </button>
          </div>
        </section>
      )}
    </section>
  );
}
