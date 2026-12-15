import { useEffect, useState } from "react";
import { pairingRequest } from "./api";
import LocalDateTime from "./LocalDateTime";
import SyncPanel, { type ConflictVersion, type SyncSummary } from "./SyncPanel";

export type PairingAction =
  | { kind: "status" | "cancel" }
  | { kind: "start"; interface: string }
  | { kind: "approve"; code: string }
  | { kind: "prepare_transfer" | "reveal_recovery_backup" | "sync_now" }
  | { kind: "conflict"; id: string }
  | { kind: "resolve"; id: string; heads: string[]; selected: string };

export type PairingStatus = {
  devices: { name: string; pairedAt: number | null }[];
  interfaces: string[];
  ready?: boolean;
  transferReady?: boolean;
  transferPreparing?: boolean;
  error?: string;
  sync?: SyncSummary;
  versions?: ConflictVersion[];
  invitation?:
    | { phase: "qr"; qr: string; seconds: number }
    | { phase: "confirm"; code: string; phone: string; seconds: number }
    | { phase: "approved"; seconds: number };
};

const errors: Record<string, string> = {
  PairingExpired:
    "The invitation expired. Create a new invitation to try again.",
  PairingInterrupted:
    "Pairing was interrupted. Create a new invitation to try again.",
  PairingUnsupported: "Device pairing is available on macOS.",
  DeviceLimit: "This vault has reached its paired device limit.",
  SecureStorageUnavailable: "Unlock the macOS Keychain to pair a device.",
  NetworkUnavailable: "Connect both devices to the same local network.",
  TrackingUnavailable:
    "Transfers are paused. Open All records for the steps to restore editing.",
  TransferPreparationFailed:
    "Could not prepare the vault. Your device is still paired. Try again while the vault is unlocked.",
  UnresolvedConflicts:
    "Resolve vault conflicts before saving a recovery backup for another device.",
  RecoveryBackupUnavailable: "Could not open the recovery backup folder.",
};

export default function DevicesPanel() {
  const [status, setStatus] = useState<PairingStatus>();
  const [network, setNetwork] = useState("");
  const [error, setError] = useState("");
  const [pollError, setPollError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const next = await pairingRequest({ kind: "status" });
        if (active) {
          setStatus(next);
          setPollError("");
        }
      } catch (failure) {
        if (active) {
          setStatus(undefined);
          setPollError(String(failure));
        }
      }
      if (active) timer = setTimeout(poll, 500);
    }
    void poll();
    return () => {
      active = false;
      clearTimeout(timer);
      void pairingRequest({ kind: "cancel" }).catch(() => {});
    };
  }, []);

  async function action(request: PairingAction) {
    setBusy(true);
    setError("");
    try {
      const next = await pairingRequest(request);
      setStatus(next);
    } catch (failure) {
      if (failure !== "Cancelled") setError(String(failure));
    } finally {
      setBusy(false);
    }
  }

  const invitation = status?.invitation;
  const message = error || pollError || status?.error;
  const selected = status?.interfaces.includes(network)
    ? network
    : (status?.interfaces[0] ?? "");
  return (
    <div className="devices-panel">
      <h2>{invitation ? "Pair a Device" : "Paired devices"}</h2>
      {message && (
        <p role="status">
          {errors[message] ??
            "Pairing is unavailable. Try again when the vault is unlocked."}
        </p>
      )}
      {invitation?.phase === "qr" && (
        <>
          <p>
            On the other device, choose <strong>Pair with a Device</strong> and
            scan this invitation.
          </p>
          <img
            className="pairing-qr"
            alt="Pairing invitation QR code"
            src={`data:image/svg+xml,${encodeURIComponent(invitation.qr)}`}
          />
          <p>
            Expires in {Math.floor(invitation.seconds / 60)}:
            {String(invitation.seconds % 60).padStart(2, "0")}
          </p>
        </>
      )}
      {invitation?.phase === "confirm" && (
        <>
          <p>Check that this code matches the one on {invitation.phone}.</p>
          <output className="pairing-code">{invitation.code}</output>
          <p>Approve on both devices only if the codes match.</p>
          {!status?.transferReady && (
            <p>
              VigiPastore will save an encrypted recovery backup on this Mac and
              prepare your vault for transfer. You can keep editing this vault
              on your Mac while offline.
            </p>
          )}
          <button
            disabled={busy}
            onClick={() =>
              void action({ kind: "approve", code: invitation.code })
            }
          >
            Codes match
          </button>
        </>
      )}
      {invitation?.phase === "approved" && (
        <p role="status">Waiting for the other device to confirm…</p>
      )}
      {invitation && (
        <button
          className="secondary"
          disabled={busy}
          onClick={() => void action({ kind: "cancel" })}
        >
          Cancel pairing
        </button>
      )}
      {status && !invitation && (
        <>
          {status.devices.length ? (
            <ul className="paired-devices">
              {status.devices.map(({ name, pairedAt }, index) => (
                <li key={`${name}-${index}`}>
                  <strong>{name}</strong>
                  <p>
                    {pairedAt === null ? (
                      "Pairing date unavailable"
                    ) : (
                      <>
                        Paired on <LocalDateTime value={pairedAt} />
                      </>
                    )}
                  </p>
                </li>
              ))}
            </ul>
          ) : (
            <p>Pair a device on the same local network.</p>
          )}
          {status.sync && (
            <SyncPanel
              status={status.sync}
              start={() => void action({ kind: "sync_now" })}
              starting={busy}
              refresh={async () => {
                setStatus(await pairingRequest({ kind: "status" }));
              }}
            />
          )}
          {status.transferPreparing && (
            <p role="status">
              Saving and verifying the encrypted recovery backup…
            </p>
          )}
          {status.transferReady && (
            <>
              <p>
                Keep this vault unlocked while your paired device downloads its
                encrypted copy.
              </p>
              <button
                className="secondary"
                disabled={busy}
                onClick={() => void action({ kind: "reveal_recovery_backup" })}
              >
                Show recovery backup
              </button>
            </>
          )}
          {!status.transferPreparing &&
            !status.transferReady &&
            status.devices.length > 0 && (
              <>
                <p>
                  Preparing the vault saves an encrypted recovery backup on this
                  Mac. You can keep editing this vault on your Mac while
                  offline.
                </p>
                <button
                  className="secondary"
                  disabled={busy}
                  onClick={() => void action({ kind: "prepare_transfer" })}
                >
                  {status.error === "TransferPreparationFailed"
                    ? "Retry preparation"
                    : "Prepare vault for transfer"}
                </button>
              </>
            )}
          {status.interfaces.length > 1 && (
            <label>
              Local network address
              <select
                value={selected}
                onChange={(event) => setNetwork(event.target.value)}
              >
                {status.interfaces.map((address) => (
                  <option key={address}>{address}</option>
                ))}
              </select>
            </label>
          )}
          <button
            disabled={
              busy ||
              status.transferPreparing ||
              status.devices.length >= 4 ||
              (!status.ready && status.interfaces.length === 0)
            }
            onClick={() => void action({ kind: "start", interface: selected })}
          >
            Pair a Device
          </button>
          {status.interfaces.length === 0 && !status.ready && (
            <p>Connect to a local network to pair a device.</p>
          )}
        </>
      )}
    </div>
  );
}
