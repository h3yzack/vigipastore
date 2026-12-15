import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { Operation, Status } from "./types";
let epoch = 0;
export async function request(operation: Operation): Promise<unknown> {
  if (operation.kind === "lock") {
    await invoke("lock_now");
    return null;
  }
  const result = await invoke("request", { epoch, operation });
  if (operation.kind === "status") epoch = (result as Status).epoch;
  return result;
}
export async function onLocked(callback: () => void) {
  return listen<number>("vault-locked", (event) => {
    epoch = event.payload;
    callback();
  });
}
export function onVaultPrepared(callback: () => void) {
  return listen("vault-prepared", callback);
}
export function onVaultSynced(callback: () => void) {
  return listen("vault-synced", callback);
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
