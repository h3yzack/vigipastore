import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi, test, expect } from "vitest";
import DevicesPanel from "./DevicesPanel";
import { pairingRequest } from "./api";

vi.mock("./api", () => ({ pairingRequest: vi.fn() }));

test("conflicts hide credentials, confirm the reviewed heads and refresh after a concurrent change", async () => {
  const status = {
    devices: [{ name: "Phone", pairedAt: null }],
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
