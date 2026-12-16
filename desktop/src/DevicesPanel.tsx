import { useEffect, useRef, useState } from "react";
import { pairingRequest } from "./api";
import LocalDateTime from "./LocalDateTime";
import SyncPanel, { type ConflictVersion, type SyncSummary } from "./SyncPanel";

export type PairingAction =
  | { kind: "status" | "cancel" }
  | { kind: "start"; interface: string }
  | { kind: "approve"; code: string }
  | { kind: "remove"; id: string }
  | { kind: "prepare_transfer" | "reveal_recovery_backup" | "sync_now" }
  | { kind: "conflict"; id: string }
  | { kind: "resolve"; id: string; heads: string[]; selected: string };

type PairedDevice = { id: string; name: string; pairedAt: number | null };

export type PairingStatus = {
  devices: PairedDevice[];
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
  AlreadyPaired: "This device is already paired.",
  DeviceNotFound: "This device is no longer paired.",
  RemovalFailed:
    "Could not remove this device. Try again while the vault is unlocked.",
  PairingExpired:
    "The invitation expired. Create a new invitation to try again.",
  PairingInterrupted:
    "Pairing was interrupted. Create a new invitation to try again.",
  PairingUnsupported: "Device pairing is available on macOS.",
  DeviceLimit: "This vault has reached its paired device limit.",
  DeviceHistoryLimit:
    "This vault has reached its lifetime device pairing limit.",
  SecureStorageUnavailable:
    "Unlock the macOS Keychain to manage paired devices.",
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
  const [removing, setRemoving] = useState<PairedDevice>();
  const requests = useRef({ version: 0, actionPending: false });
  const dialog = useRef<HTMLDialogElement>(null);
  const showRemoval = removing !== undefined;

  useEffect(() => {
    if (!showRemoval) return;
    const previous = document.activeElement as HTMLElement | null;
    dialog.current?.showModal();
    return () => previous?.focus();
  }, [showRemoval]);

  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      const { version, actionPending } = requests.current;
      if (!actionPending) {
        try {
          const next = await pairingRequest({ kind: "status" });
          if (active && requests.current.version === version) {
            setStatus(next);
            setPollError("");
          }
        } catch (failure) {
          if (active && requests.current.version === version) {
            setStatus(undefined);
            setPollError(String(failure));
          }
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
    if (requests.current.actionPending) return;
    requests.current = {
      version: requests.current.version + 1,
      actionPending: true,
    };
    setBusy(true);
    setError("");
    try {
      const next = await pairingRequest(request);
      setStatus(next);
      setPollError("");
      if (request.kind === "remove") setRemoving(undefined);
    } catch (failure) {
      if (failure !== "Cancelled") setError(String(failure));
    } finally {
      requests.current.actionPending = false;
      setBusy(false);
    }
  }

  const invitation = status?.invitation;
  const message = error || pollError || status?.error;
  const repeatedName = (device: PairedDevice) =>
    status?.devices.some(
      (other) => other.id !== device.id && other.name === device.name,
    );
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
              {status.devices.map((device) => (
                <li key={device.id}>
                  <div>
                    <strong>{device.name}</strong>
                    <p>
                      {device.pairedAt === null ? (
                        "Pairing date unavailable"
                      ) : (
                        <>
                          Paired on <LocalDateTime value={device.pairedAt} />
                        </>
                      )}
                    </p>
                    {repeatedName(device) && (
                      <p>Device ID ending in {device.id.slice(-8)}</p>
                    )}
                  </div>
                  <button
                    type="button"
                    className="secondary"
                    disabled={busy}
                    onClick={() => {
                      setError("");
                      setRemoving(device);
                    }}
                  >
                    Remove device
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <p>Pair a device on the same local network.</p>
          )}
          {status.sync &&
            (status.devices.length > 0 ||
              status.sync.conflicts.length > 0 ||
              status.sync.recoveryRequired) && (
              <SyncPanel
                status={status.sync}
                hasPairedDevices={status.devices.length > 0}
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
              {status.devices.length > 0 && (
                <p>
                  Keep this vault unlocked while your paired device downloads
                  its encrypted copy.
                </p>
              )}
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
          {status.interfaces.length === 0 &&
            !status.ready &&
            message !== "NetworkUnavailable" && (
              <p>Connect to a local network to pair a device.</p>
            )}
        </>
      )}
      {removing && (
        <dialog
          ref={dialog}
          aria-labelledby="remove-device-title"
          onCancel={(event) => {
            event.preventDefault();
            if (!busy) setRemoving(undefined);
          }}
        >
          <h2 id="remove-device-title">Remove {removing.name}?</h2>
          {repeatedName(removing) && (
            <p>Device ID ending in {removing.id.slice(-8)}</p>
          )}
          <p>
            This device keeps any copy of the vault it already has. It will lose
            sync access and cannot pair with this vault again.
          </p>
          {error && <p role="alert">{errors[error] ?? errors.RemovalFailed}</p>}
          <div className="actions">
            <button
              autoFocus
              disabled={busy}
              onClick={() => setRemoving(undefined)}
            >
              Cancel
            </button>
            <button
              className="danger"
              disabled={busy}
              onClick={() => void action({ kind: "remove", id: removing.id })}
            >
              Confirm removal
            </button>
          </div>
        </dialog>
      )}
    </div>
  );
}
