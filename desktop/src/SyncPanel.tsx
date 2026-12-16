import { useEffect, useRef, useState } from "react";
import { pairingRequest } from "./api";
import LocalDateTime from "./LocalDateTime";
import type { RecordInput } from "./types";

export type SyncSummary = {
  pending: number;
  lastSuccess: number | null;
  conflicts: string[];
  recoveryRequired?: boolean;
  state:
    "ready" | "waiting" | "syncing" | "offline" | "reconciliation" | "error";
};

export type ConflictVersion = {
  head: string;
  record: (RecordInput & { modifiedAt?: number }) | null;
};

const messages: Record<SyncSummary["state"], string> = {
  ready: "Open VigiPastore on a paired device to sync on the same network.",
  waiting:
    "Waiting for a paired device. Keep both vaults unlocked on the same network.",
  syncing: "Syncing with paired devices…",
  offline:
    "Connect both devices to the same network. You can keep editing offline.",
  reconciliation:
    "Sync paused because the devices could not verify the same vault history.",
  error:
    "Sync was interrupted. Open VigiPastore on both devices and try again.",
};

export default function SyncPanel({
  status,
  hasPairedDevices,
  start,
  refresh,
  starting,
}: {
  status: SyncSummary;
  hasPairedDevices: boolean;
  start: () => void;
  refresh: () => Promise<void>;
  starting: boolean;
}) {
  const [review, setReview] = useState<{
    id: string;
    versions: ConflictVersion[];
  } | null>(null);
  const [selected, setSelected] = useState<ConflictVersion | null>(null);
  const [revealed, setRevealed] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    const conceal = () => setRevealed("");
    window.addEventListener("blur", conceal);
    return () => {
      window.removeEventListener("blur", conceal);
      mounted.current = false;
    };
  }, []);

  async function load(id: string, changed = false) {
    setBusy(true);
    setSelected(null);
    setRevealed("");
    setReview(null);
    setMessage("");
    try {
      const { versions } = await pairingRequest({ kind: "conflict", id });
      if (!mounted.current) return;
      if (!versions || versions.length < 2) throw "ConflictChanged";
      setReview({ id, versions });
      if (changed)
        setMessage(
          "The versions changed. Review them again before confirming.",
        );
    } catch {
      if (!mounted.current) return;
      setMessage(
        "This conflict is no longer available. Check the updated list.",
      );
      await refresh().catch(() => {});
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  async function confirm() {
    if (!review || !selected) return;
    setBusy(true);
    setRevealed("");
    try {
      await pairingRequest({
        kind: "resolve",
        id: review.id,
        heads: review.versions.map(({ head }) => head),
        selected: selected.head,
      });
      if (!mounted.current) return;
      setReview(null);
      setSelected(null);
      setMessage("Resolution saved on this Mac.");
      await refresh().catch(() => {});
    } catch (failure) {
      if (!mounted.current) return;
      if (failure === "ConflictChanged") {
        await load(review.id, true);
      } else {
        setMessage("Could not save the resolution. Try again.");
      }
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  const heading = hasPairedDevices ? "Wi-Fi sync" : "Sync history";
  const resolutionScope = hasPairedDevices
    ? "on all paired devices"
    : "in this vault";
  return (
    <section className="sync-panel" aria-label={heading}>
      <h2>{review ? "Review conflict" : heading}</h2>
      {status.recoveryRequired && (
        <p role="status">
          Some edits are excluded from this vault because they depend on changes
          made by a removed device after its last accepted change.
        </p>
      )}
      {message && <p role="status">{message}</p>}
      {review ? (
        <>
          <p>Review the changes and choose the version to keep.</p>
          {review.versions.map(({ head, record }, index) => (
            <div className="sync-version" key={head}>
              <h3>Version {index + 1}</h3>
              <p>{record?.title ?? "Record deleted"}</p>
              {record?.modifiedAt !== undefined && (
                <p>
                  Edited <LocalDateTime value={record.modifiedAt} />
                </p>
              )}
              {record &&
                (revealed === head ? (
                  <dl>
                    <dt>Username</dt>
                    <dd>{record.login || "—"}</dd>
                    <dt>Password</dt>
                    <dd>{record.password || "—"}</dd>
                    <dt>Website</dt>
                    <dd>{record.website || "—"}</dd>
                    <dt>Notes</dt>
                    <dd>{record.notes || "—"}</dd>
                    <dt>Tags</dt>
                    <dd>{record.tags.join(", ") || "—"}</dd>
                  </dl>
                ) : (
                  <p>Credentials and details hidden</p>
                ))}
              {record && (
                <button
                  className="secondary"
                  disabled={busy}
                  onClick={() => setRevealed(revealed === head ? "" : head)}
                >
                  {revealed === head
                    ? "Hide credentials"
                    : "Reveal credentials"}
                </button>
              )}
              <button
                className="secondary"
                disabled={busy}
                onClick={() => {
                  setSelected({ head, record });
                  setRevealed("");
                }}
              >
                {record ? `Keep version ${index + 1}` : "Keep deletion"}
              </button>
            </div>
          ))}
          {selected && (
            <div>
              <p>
                {selected.record
                  ? `Keep “${selected.record.title}” ${resolutionScope}?`
                  : `Delete this record ${resolutionScope}?`}
              </p>
              <button disabled={busy} onClick={() => void confirm()}>
                {selected.record ? "Confirm version" : "Confirm deletion"}
              </button>
            </div>
          )}
          <button
            className="secondary"
            disabled={busy}
            onClick={() => {
              setReview(null);
              setRevealed("");
              setSelected(null);
              setMessage("");
            }}
          >
            Back to {heading}
          </button>
        </>
      ) : (
        <>
          {hasPairedDevices && (
            <>
              <dl className="sync-summary">
                <dt>Pending local changes</dt>
                <dd>{status.pending}</dd>
                <dt>Conflicts</dt>
                <dd>{status.conflicts.length}</dd>
                <dt>Last successful sync</dt>
                <dd>
                  {status.lastSuccess === null ? (
                    "Never"
                  ) : (
                    <LocalDateTime value={status.lastSuccess} />
                  )}
                </dd>
              </dl>
              <p role="status">{messages[status.state]}</p>
              <button
                disabled={
                  starting ||
                  status.state === "syncing" ||
                  status.state === "offline"
                }
                onClick={start}
              >
                Sync now
              </button>
            </>
          )}
          {status.conflicts.length > 0 && (
            <ul className="sync-conflicts">
              {status.conflicts.map((id, index) => (
                <li key={id}>
                  <button
                    className="secondary"
                    disabled={busy}
                    onClick={() => void load(id)}
                  >
                    Review conflict {index + 1}
                  </button>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </section>
  );
}
