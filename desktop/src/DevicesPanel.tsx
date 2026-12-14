import { useEffect, useState } from "react";
import { pairingRequest } from "./api";
import LocalDateTime from "./LocalDateTime";

export type PairingAction =
  | { kind: "status" | "cancel" }
  | { kind: "start"; interface: string }
  | { kind: "approve"; code: string };

export type PairingStatus = {
  devices: { name: string; pairedAt: number | null }[];
  interfaces: string[];
  ready?: boolean;
  error?: string;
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
};

export default function DevicesPanel() {
  const [status, setStatus] = useState<PairingStatus>();
  const [network, setNetwork] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const next = await pairingRequest({ kind: "status" });
        if (active) {
          setStatus(next);
          setError("");
        }
      } catch (failure) {
        if (active) {
          setStatus(undefined);
          setError(String(failure));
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
      setStatus(await pairingRequest(request));
    } catch (failure) {
      setError(String(failure));
    } finally {
      setBusy(false);
    }
  }

  const invitation = status?.invitation;
  const message = error || status?.error;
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
