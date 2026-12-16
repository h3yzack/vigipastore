import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi, test, expect } from "vitest";
import DevicesPanel from "./DevicesPanel";
import { pairingRequest } from "./api";

vi.mock("./api", () => ({ pairingRequest: vi.fn() }));

test("conflicts hide credentials, confirm the reviewed heads and refresh after a concurrent change", async () => {
  const status = {
    devices: [{ id: "first", name: "Phone", pairedAt: null }],
    interfaces: [],
    ready: true,
    transferReady: true,
    sync: {
      pending: 2,
      lastSuccess: null,
      conflicts: ["abc"],
      state: "waiting" as const,
    },
  };
  let changed = false;
  vi.mocked(pairingRequest).mockImplementation(async (action) => {
    if (action.kind === "conflict")
      return {
        ...status,
        versions: [
          {
            head: "a:1",
            record: {
              title: changed ? "Updated" : "Bank",
              login: "private login",
              password: "secret",
              website: "",
              notes: "",
              tags: [],
            },
          },
          { head: "b:2", record: null },
        ],
      };
    if (action.kind === "resolve") {
      changed = true;
      throw "ConflictChanged";
    }
    return status;
  });
  render(<DevicesPanel />);
  await userEvent.click(
    await screen.findByRole("button", { name: "Review conflict 1" }),
  );
  expect(screen.getByText("Bank")).toBeVisible();
  expect(screen.queryByText("private login")).toBeNull();
  expect(screen.queryByText("secret")).toBeNull();
  await userEvent.click(
    screen.getAllByRole("button", { name: "Reveal credentials" })[0],
  );
  expect(screen.getByText("secret")).toBeVisible();
  await userEvent.click(screen.getByRole("button", { name: "Keep deletion" }));
  expect(changed).toBe(false);
  await userEvent.click(
    screen.getByRole("button", { name: "Confirm deletion" }),
  );
  expect(vi.mocked(pairingRequest)).toHaveBeenCalledWith({
    kind: "resolve",
    id: "abc",
    heads: ["a:1", "b:2"],
    selected: "b:2",
  });
  expect(await screen.findByText("Updated")).toBeVisible();
  expect(screen.queryByText("secret")).toBeNull();
});

test("removal confirms the selected stable identity even for two devices with the same name", async () => {
  const devices = [
    { id: "first", name: "Phone", pairedAt: null },
    { id: "second", name: "Phone", pairedAt: null },
  ];
  vi.mocked(pairingRequest).mockImplementation(async (action) => ({
    devices: action.kind === "remove" ? [devices[0]] : devices,
    interfaces: [],
    error: "NetworkUnavailable",
  }));
  const user = userEvent.setup();
  render(<DevicesPanel />);
  const buttons = await screen.findAllByRole("button", {
    name: "Remove device",
  });
  await user.click(buttons[1]);
  expect(screen.getByRole("dialog", { name: "Remove Phone?" })).toBeVisible();
  expect(
    screen.getByText(/keeps any copy of the vault it already has/),
  ).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  expect(vi.mocked(pairingRequest)).not.toHaveBeenCalledWith(
    expect.objectContaining({ kind: "remove" }),
  );
  await user.click(buttons[1]);
  await user.click(screen.getByRole("button", { name: "Confirm removal" }));
  expect(vi.mocked(pairingRequest)).toHaveBeenCalledWith({
    kind: "remove",
    id: "second",
  });
  expect(
    await screen.findAllByRole("button", { name: "Remove device" }),
  ).toHaveLength(1);
});

test("removing the last device hides Wi-Fi sync controls and preserves backup access", async () => {
  const device = { id: "first", name: "Phone", pairedAt: null };
  let devices = [device];
  vi.mocked(pairingRequest).mockImplementation(async (action) => {
    if (action.kind === "remove") devices = [];
    return {
      devices,
      interfaces: [],
      ready: true,
      transferReady: true,
      sync: { pending: 1, lastSuccess: null, conflicts: [], state: "ready" },
    };
  });
  const user = userEvent.setup();
  render(<DevicesPanel />);
  expect(await screen.findByRole("button", { name: "Sync now" })).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Remove device" }));
  await user.click(screen.getByRole("button", { name: "Confirm removal" }));
  expect(
    await screen.findByText("Pair a device on the same local network."),
  ).toBeVisible();
  expect(screen.queryByRole("heading", { name: "Wi-Fi sync" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Sync now" })).toBeNull();
  expect(
    screen.getByRole("button", { name: "Show recovery backup" }),
  ).toBeVisible();
  expect(screen.getByRole("button", { name: "Pair a Device" })).toBeVisible();
});

test("existing conflicts remain reviewable with zero paired devices", async () => {
  vi.mocked(pairingRequest).mockResolvedValue({
    devices: [],
    interfaces: [],
    ready: true,
    transferReady: true,
    sync: { pending: 1, lastSuccess: null, conflicts: ["abc"], state: "ready" },
  });
  render(<DevicesPanel />);
  expect(
    await screen.findByRole("button", { name: "Review conflict 1" }),
  ).toBeVisible();
  expect(screen.queryByRole("button", { name: "Sync now" })).toBeNull();
  expect(screen.queryByText("Pending local changes")).toBeNull();
});
