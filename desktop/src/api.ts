import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { Operation, Status, TouchIdStatus } from "./types";
let epoch = 0;
export async function request(operation: Operation): Promise<unknown> {
  if (operation.kind === "lock") {
    await invoke("lock_now");
    return null;
  }
  const result = await invoke("request", { epoch, operation });
  if (operation.kind === "status")
    epoch = Math.max(epoch, (result as Status).epoch);
  return result;
}
export async function onLocked(callback: () => void) {
  return listen<number>("vault-locked", (event) => {
    if (event.payload < epoch) return;
    epoch = event.payload;
    callback();
  });
}
export function onVaultPrepared(callback: () => void) {
  return listen<number>("vault-prepared", (event) => {
    if (event.payload === epoch) callback();
  });
}
export function onVaultSynced(callback: () => void) {
  return listen<number>("vault-synced", (event) => {
    if (event.payload === epoch) callback();
  });
}
export function activity() {
  void invoke("activity").catch(() => {});
}

export function pairingRequest(action: import("./DevicesPanel").PairingAction) {
  return invoke<import("./DevicesPanel").PairingStatus>("pairing_request", {
    epoch,
    action,
  });
}

export function browserRequest(
  kind: "status" | "setup" | "approve" | "cancel" | "disconnect",
  code?: string,
) {
  const action = kind === "approve" ? { approve: { code } } : kind;
  return invoke("browser_request", { epoch, action });
}

export function touchIdStatus(id?: string) {
  return invoke<TouchIdStatus>("touch_id_request", {
    epoch,
    action: { kind: "status", id: id ?? null },
  });
}

export function touchIdRequest(
  action:
    | { kind: "enable"; password: string }
    | { kind: "disable" }
    | { kind: "unlock"; id: string | null },
) {
  return invoke("touch_id_request", { epoch, action });
}
