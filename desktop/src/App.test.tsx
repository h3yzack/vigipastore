import { render, screen, waitFor, act } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi, test, expect } from "vitest";
import App from "./App";
import { request, onLocked } from "./api";
vi.mock("./api", () => ({
  request: vi.fn(),
  onLocked: vi.fn(() => Promise.resolve(() => {})),
}));
const call = vi.mocked(request);
const status = {
  epoch: 0,
  locked: true,
  exists: true,
  creationEnabled: true,
  timeout: 300,
};
test.each([
  [true, "Settings", "Unlock vault"],
  [true, "Backup & restore", "Unlock vault"],
  [false, "Settings", "Create test vault"],
  [false, "Backup & restore", "Create test vault"],
])(
  "locked navigation returns from %s/%s to %s without restarting",
  async (exists, destination, action) => {
    call.mockImplementation(async (op) =>
      op.kind === "status" ? { ...status, exists } : null,
    );
    render(<App />);
    await screen.findByRole("button", { name: action });
    await userEvent.click(screen.getByRole("button", { name: destination }));
    expect(screen.queryByLabelText("Master password")).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "All records" }));
    expect(screen.getByLabelText("Master password")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: action })).toBeEnabled();
    expect(
      screen.getByRole("button", { name: "Password generator" }),
    ).toBeDisabled();
    expect(
      screen.queryByRole("button", { name: "+ New record" }),
    ).not.toBeInTheDocument();
  },
);
test("unlock failure is accessible and never exposes backend error details", async () => {
  call.mockImplementation(async (op) => {
    if (op.kind === "status") return status;
    throw "UnlockFailed";
  });
  render(<App />);
  await screen.findByRole("button", { name: "Unlock vault" });
  await userEvent.type(
    screen.getByLabelText("Master password"),
    "test password",
  );
  await userEvent.click(screen.getByRole("button", { name: "Unlock vault" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Unable to unlock",
  );
});
test("manual lock clears displayed record and secret-bearing form state", async () => {
  let locked = false;
  call.mockImplementation(async (op) => {
    if (op.kind === "lock") {
      locked = true;
      return null;
    }
    if (op.kind === "status") return { ...status, locked };
    if (op.kind === "list")
      return [
        { id: "11".repeat(16), title: "GitHub", login: "alex@example.test" },
      ];
    if (op.kind === "read")
      return {
        id: "11".repeat(16),
        title: "GitHub",
        login: "alex@example.test",
        password: "test-secret",
        notes: "private note",
        tags: [],
        website: "",
      };
    return null;
  });
  render(<App />);
  await userEvent.click(await screen.findByRole("button", { name: /GitHub/ }));
  await screen.findByText("private note");
  await userEvent.click(screen.getByRole("button", { name: "Lock vault" }));
  await screen.findByRole("button", { name: "Unlock vault" });
  expect(screen.queryByText("private note")).not.toBeInTheDocument();
});
test("native lock event discards late responses", async () => {
  let lock: () => void = () => {};
  vi.mocked(onLocked).mockImplementation(async (cb) => {
    lock = cb;
    return () => {};
  });
  let resolve: (v: unknown) => void = () => {};
  let locked = false;
  call.mockImplementation(async (op) => {
    if (op.kind === "status") return { ...status, locked };
    if (op.kind === "list")
      return new Promise((r) => {
        resolve = r;
      });
    return null;
  });
  render(<App />);
  await waitFor(() =>
    expect(call).toHaveBeenCalledWith(
      expect.objectContaining({ kind: "list" }),
    ),
  );
  locked = true;
  await act(async () => {
    lock();
    resolve([
      { id: "11".repeat(16), title: "Late secret title", login: "private" },
    ]);
  });
  await screen.findByRole("button", { name: "Unlock vault" });
  expect(screen.queryByText("Late secret title")).not.toBeInTheDocument();
});

test("create confirmation and gated creation are visible before any vault is written", async () => {
  call.mockImplementation(async (op) =>
    op.kind === "status"
      ? { ...status, exists: false, creationEnabled: false }
      : null,
  );
  render(<App />);
  expect(
    await screen.findByRole("button", { name: "Create test vault" }),
  ).toBeDisabled();
  expect(screen.getByLabelText("Confirm master password")).toBeInTheDocument();
  expect(
    screen.getByText(/New vault creation is disabled/),
  ).toBeInTheDocument();
});
test("CRUD requires an explicit deletion confirmation and reveals passwords only on request", async () => {
  const id = "22".repeat(16);
  let deleted = false;
  call.mockImplementation(async (op) => {
    if (op.kind === "status") return { ...status, locked: false };
    if (op.kind === "list")
      return deleted ? [] : [{ id, title: "Example", login: "test" }];
    if (op.kind === "read")
      return {
        id,
        title: "Example",
        login: "test",
        password: "hidden-test-password",
        notes: "",
        website: "",
        tags: [],
      };
    if (op.kind === "delete") deleted = true;
    return null;
  });
  render(<App />);
  await userEvent.click(await screen.findByRole("button", { name: /Example/ }));
  await screen.findByRole("button", { name: "Reveal password" });
  expect(screen.queryByText("hidden-test-password")).not.toBeInTheDocument();
  await userEvent.click(
    screen.getByRole("button", { name: "Reveal password" }),
  );
  expect(screen.getByText("hidden-test-password")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Delete" }));
  expect(call).not.toHaveBeenCalledWith(
    expect.objectContaining({ kind: "delete" }),
  );
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Delete" }));
  await userEvent.click(screen.getByRole("button", { name: "Confirm delete" }));
  await screen.findByText("Record deleted.");
  expect(deleted).toBe(true);
});
test("generator sends configurable length and classes to Rust and copies through a narrow command", async () => {
  call.mockImplementation(async (op) => {
    if (op.kind === "status") return { ...status, locked: false };
    if (op.kind === "list") return [];
    if (op.kind === "generate") return "Ab12!xyz";
    return null;
  });
  render(<App />);
  await userEvent.click(
    await screen.findByRole("button", { name: "Password generator" }),
  );
  await userEvent.clear(screen.getByLabelText("Length"));
  await userEvent.type(screen.getByLabelText("Length"), "8");
  await userEvent.click(
    screen.getByRole("button", { name: "Generate password" }),
  );
  expect(await screen.findByLabelText("Generated password")).toHaveTextContent(
    "Ab12!xyz",
  );
  expect(call).toHaveBeenCalledWith({
    kind: "generate",
    length: 8,
    uppercase: true,
    lowercase: true,
    digits: true,
    symbols: true,
  });
  await userEvent.click(
    screen.getByRole("button", { name: "Copy generated password" }),
  );
  expect(call).toHaveBeenCalledWith({
    kind: "copy",
    id: null,
    field: "generated",
  });
});
test("clean installation recovery requires explicit activation after verification", async () => {
  let exists = false;
  call.mockImplementation(async (op) => {
    if (op.kind === "status") return { ...status, exists };
    if (op.kind === "recovery_list")
      return [
        { id: "33".repeat(16), title: "Recovered record", login: "user" },
      ];
    if (op.kind === "recovery_activate") exists = true;
    return null;
  });
  render(<App />);
  await userEvent.click(
    await screen.findByRole("button", {
      name: "Recover from encrypted backup",
    }),
  );
  await userEvent.type(
    screen.getByLabelText("Backup master password"),
    "backup password",
  );
  await userEvent.click(
    screen.getByRole("button", { name: "Choose encrypted backup" }),
  );
  await screen.findByText("Recovered record");
  expect(exists).toBe(false);
  expect(call).not.toHaveBeenCalledWith({ kind: "recovery_activate" });
  await userEvent.click(
    screen.getByRole("button", { name: "Use recovered vault on this device" }),
  );
  await screen.findByRole("button", { name: "Unlock vault" });
  expect(exists).toBe(true);
});
test("record form sends title, optional fields and tags without losing Unicode", async () => {
  call.mockImplementation(async (op) => {
    if (op.kind === "status") return { ...status, locked: false };
    if (op.kind === "list") return [];
    if (op.kind === "save") return "44".repeat(16);
    if (op.kind === "read")
      return {
        id: "44".repeat(16),
        title: "家",
        login: "",
        password: "",
        notes: "",
        website: "",
        tags: ["Personal", "家"],
      };
    return null;
  });
  render(<App />);
  await userEvent.click(
    await screen.findByRole("button", { name: "+ New record" }),
  );
  await userEvent.type(screen.getByLabelText("Title"), "家");
  await userEvent.type(
    screen.getByLabelText("Tags, separated by commas"),
    "Personal, 家",
  );
  await userEvent.click(screen.getByRole("button", { name: "Save record" }));
  await screen.findByText("Record saved.");
  expect(call).toHaveBeenCalledWith({
    kind: "save",
    id: null,
    record: {
      title: "家",
      login: "",
      password: "",
      website: "",
      notes: "",
      tags: ["Personal", "家"],
    },
  });
});

test("a pending save prevents navigation and additional edits until its result arrives", async () => {
  let finish: (id: unknown) => void = () => {};
  call.mockImplementation(async (op) => {
    if (op.kind === "status") return { ...status, locked: false };
    if (op.kind === "list")
      return [{ id: "55".repeat(16), title: "Other record", login: "" }];
    if (op.kind === "save")
      return new Promise((r) => {
        finish = r;
      });
    if (op.kind === "read")
      return {
        id: "55".repeat(16),
        title: "Saved",
        login: "",
        password: "",
        website: "",
        notes: "",
        tags: [],
      };
    return null;
  });
  render(<App />);
  await userEvent.click(
    await screen.findByRole("button", { name: "+ New record" }),
  );
  await userEvent.type(screen.getByLabelText("Title"), "Saved");
  await userEvent.click(screen.getByRole("button", { name: "Save record" }));
  expect(
    screen.getByRole("button", { name: "Password generator" }),
  ).toBeDisabled();
  expect(screen.getByRole("button", { name: /Other record/ })).toBeDisabled();
  expect(screen.getByLabelText("Title")).toBeDisabled();
  expect(screen.getByRole("button", { name: "Cancel" })).toBeDisabled();
  await act(async () => finish("55".repeat(16)));
  await screen.findByText("Record saved.");
  expect(
    screen.getByRole("button", { name: "Password generator" }),
  ).toBeEnabled();
});
