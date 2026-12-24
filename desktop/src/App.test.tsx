import { render, screen, waitFor, act, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi, test, expect } from "vitest";
import App from "./App";
import {
  request,
  onLocked,
  onVaultSynced,
  pairingRequest,
  browserRequest,
  touchIdRequest,
  touchIdStatus,
} from "./api";
vi.mock("./api", () => ({
  request: vi.fn(),
  pairingRequest: vi.fn(),
  browserRequest: vi.fn(),
  touchIdRequest: vi.fn(),
  touchIdStatus: vi.fn(),
  onLocked: vi.fn(() => Promise.resolve(() => {})),
  onVaultPrepared: vi.fn(() => Promise.resolve(() => {})),
  onVaultSynced: vi.fn(() => Promise.resolve(() => {})),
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
  ["test", true, true],
  ["stable-release", true, true],
  ["stable-release", false, false],
])(
  "the %s build (development=%s) shows the expected release banner",
  async (mode, development, showBanner) => {
    vi.stubEnv("MODE", mode);
    vi.stubEnv("DEV", development);
    try {
      call.mockImplementation(async ({ kind }) =>
        kind === "status" ? status : null,
      );
      render(<App />);
      await screen.findByRole("button", { name: "Unlock vault" });
      const banner = screen.queryByText(/Experimental build/);
      if (showBanner) expect(banner).toBeVisible();
      else expect(banner).not.toBeInTheDocument();
    } finally {
      vi.unstubAllEnvs();
    }
  },
);
test.each([
  [true, "Unlock vault"],
  [false, "Create vault"],
])(
  "locked vault (exists=%s) offers restore and a return to %s without main navigation",
  async (exists, action) => {
    call.mockImplementation(async (op) =>
      op.kind === "status" ? { ...status, exists } : null,
    );
    render(<App />);
    await screen.findByRole("button", { name: action });
    expect(screen.queryByRole("navigation")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Devices" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText(/This cannot reset a forgotten password/),
    ).not.toBeInTheDocument();
    await userEvent.click(
      screen.getByRole("button", { name: "Restore vault from backup" }),
    );
    expect(
      screen.getByText(/This cannot reset a forgotten password/),
    ).toBeInTheDocument();
    expect(screen.queryByLabelText("Master password")).not.toBeInTheDocument();
    expect(screen.queryByRole("navigation")).not.toBeInTheDocument();
    if (exists) {
      expect(
        screen.getByText(/Unlock your vault to import/),
      ).toBeInTheDocument();
      expect(
        screen.queryByLabelText("Backup master password"),
      ).not.toBeInTheDocument();
    } else {
      await userEvent.type(
        screen.getByLabelText("Backup master password"),
        "dummy backup password",
      );
    }
    await userEvent.click(screen.getByRole("button", { name: "← Back" }));
    expect(screen.getByLabelText("Master password")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: action })).toBeEnabled();
    await userEvent.click(
      screen.getByRole("button", { name: "Restore vault from backup" }),
    );
    if (!exists)
      expect(screen.getByLabelText("Backup master password")).toHaveValue("");
  },
);
test("main navigation appears after unlock and disappears on a native lock event", async () => {
  let locked = true;
  let lock: () => void = () => {};
  vi.mocked(onLocked).mockImplementation(async (cb) => {
    lock = cb;
    return () => {};
  });
  call.mockImplementation(async (op) => {
    if (op.kind === "status") return { ...status, locked };
    if (op.kind === "unlock") locked = false;
    if (op.kind === "list") return [];
    return null;
  });
  render(<App />);
  await screen.findByRole("button", { name: "Unlock vault" });
  expect(screen.queryByRole("navigation")).not.toBeInTheDocument();
  await userEvent.type(
    screen.getByLabelText("Master password"),
    "dummy password",
  );
  await userEvent.click(screen.getByRole("button", { name: "Unlock vault" }));
  await screen.findByRole("navigation", { name: "Main navigation" });
  expect(screen.getByRole("button", { name: /^All records/ })).toBeEnabled();
  for (const name of ["Password generator", "Settings"])
    expect(screen.getByRole("button", { name })).toBeEnabled();
  expect(
    within(
      screen.getByRole("navigation", { name: "Main navigation" }),
    ).queryByRole("button", { name: "Backup & restore" }),
  ).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Settings" }));
  locked = true;
  await act(async () => lock());
  await screen.findByRole("button", { name: "Unlock vault" });
  expect(screen.queryByRole("navigation")).not.toBeInTheDocument();
  expect(
    screen.queryByRole("heading", { name: "Settings" }),
  ).not.toBeInTheDocument();
});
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
        createdAt: 1700000000000,
        modifiedAt: 1700000000123,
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
  expect(screen.queryByRole("navigation")).not.toBeInTheDocument();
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
    await screen.findByRole("button", { name: "Create vault" }),
  ).toBeDisabled();
  expect(screen.getByLabelText("Confirm master password")).toBeInTheDocument();
  expect(
    screen.getByText(/New vault creation is disabled/),
  ).toBeInTheDocument();
});
test("first launch offers normal vault creation and submits master password confirmation", async () => {
  call.mockImplementation(async (op) =>
    op.kind === "status"
      ? { ...status, exists: false, creationEnabled: true }
      : null,
  );
  render(<App />);
  const create = await screen.findByRole("button", { name: "Create vault" });
  expect(create).toBeEnabled();
  await userEvent.type(
    screen.getByLabelText("Master password", { exact: true }),
    "synthetic password",
  );
  await userEvent.type(
    screen.getByLabelText("Confirm master password"),
    "synthetic password",
  );
  await userEvent.click(create);
  await waitFor(() =>
    expect(call).toHaveBeenCalledWith({
      kind: "create",
      password: "synthetic password",
      confirmation: "synthetic password",
    }),
  );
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
        createdAt: 1700000000000,
        modifiedAt: 1700000000123,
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
  const edit = await screen.findByRole("button", { name: "Edit record" });
  expect(edit).toHaveAttribute("title", "Edit record");
  await userEvent.click(edit);
  expect(
    screen.getByRole("heading", { name: "Edit record" }),
  ).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));

  const reveal = screen.getByRole("button", { name: "Reveal password" });
  expect(reveal).toHaveAttribute("title", "Reveal password");
  expect(screen.queryByText("hidden-test-password")).not.toBeInTheDocument();
  await userEvent.click(reveal);
  expect(screen.getByText("hidden-test-password")).toBeInTheDocument();
  const hide = screen.getByRole("button", { name: "Hide password" });
  expect(hide).toHaveAttribute("title", "Hide password");
  await userEvent.click(hide);
  expect(screen.queryByText("hidden-test-password")).not.toBeInTheDocument();

  const remove = screen.getByRole("button", { name: "Delete record" });
  expect(remove).toHaveAttribute("title", "Delete record");
  await userEvent.click(remove);
  expect(call).not.toHaveBeenCalledWith(
    expect.objectContaining({ kind: "delete" }),
  );
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Delete record" }));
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
test("the desktop generator preserves both modes and copies only the current result", async () => {
  let locked = false;
  call.mockImplementation(async (op) => {
    if (op.kind === "status") return { ...status, locked };
    if (op.kind === "list") return [];
    if (op.kind === "generate") return "Ab12!xyz";
    if (op.kind === "generate_passphrase") return "maple orbit river pencil";
    if (op.kind === "lock") locked = true;
    return null;
  });
  const user = userEvent.setup();
  render(<App />);
  await user.click(
    await screen.findByRole("button", { name: "Password generator" }),
  );
  expect(screen.getByRole("button", { name: "Password" })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  await user.clear(screen.getByLabelText("Length"));
  await user.type(screen.getByLabelText("Length"), "8");
  await user.click(screen.getByRole("button", { name: "Generate password" }));
  await screen.findByLabelText("Generated password");

  await user.click(screen.getByRole("button", { name: "Passphrase" }));
  expect(
    screen.queryByRole("button", { name: "Copy generated password" }),
  ).not.toBeInTheDocument();
  const wordCount = screen.getByRole("spinbutton", { name: "Word count" });
  expect(wordCount).toHaveValue(6);
  expect(screen.getByLabelText("Separator")).toHaveValue("-");
  await user.clear(wordCount);
  await user.type(wordCount, "4");
  await user.selectOptions(screen.getByLabelText("Separator"), " ");
  await user.click(screen.getByRole("button", { name: "Generate passphrase" }));
  expect(
    await screen.findByLabelText("Generated passphrase"),
  ).toHaveTextContent("maple orbit river pencil");
  expect(call).toHaveBeenCalledWith({
    kind: "generate_passphrase",
    word_count: 4,
    separator: " ",
  });
  await user.click(
    screen.getByRole("button", { name: "Copy generated passphrase" }),
  );
  expect(call).toHaveBeenCalledWith({
    kind: "copy",
    id: null,
    field: "generated",
  });
  expect(
    await screen.findByText("Copied. Clears after 30 seconds if unchanged."),
  ).toBeVisible();

  await user.click(screen.getByRole("button", { name: "Password" }));
  expect(screen.getByLabelText("Length")).toHaveValue(8);
  await user.click(screen.getByRole("button", { name: "Passphrase" }));
  expect(screen.getByRole("spinbutton", { name: "Word count" })).toHaveValue(4);
  expect(screen.getByLabelText("Separator")).toHaveValue(" ");
  expect(
    screen.queryByLabelText("Generated passphrase"),
  ).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Generate passphrase" }));
  await screen.findByLabelText("Generated passphrase");
  await user.click(screen.getByRole("button", { name: "Lock vault" }));
  await screen.findByRole("button", { name: "Unlock vault" });
  expect(
    screen.queryByText("maple orbit river pencil"),
  ).not.toBeInTheDocument();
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
      name: "Restore vault from backup",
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
    screen.getByRole("button", { name: "Restore as My vault" }),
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
        createdAt: 1700000000000,
        modifiedAt: 1700000000123,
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
    screen.getByRole("combobox", { name: "Tags" }),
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

test("tag filtering combines with Favorites and search and can be cleared independently", async () => {
  const taggedRows = [
    {
      id: "one",
      title: "Work email",
      login: "alex",
      favorite: true,
      tags: ["仕事"],
    },
    {
      id: "two",
      title: "Work notes",
      login: "",
      favorite: false,
      tags: ["仕事"],
    },
    {
      id: "three",
      title: "Work calendar",
      login: "",
      favorite: true,
      tags: ["Personal"],
    },
    {
      id: "four",
      title: "Photo library",
      login: "",
      favorite: true,
      tags: ["仕事"],
    },
  ];
  call.mockImplementation(async (op) => {
    if (op.kind === "status") return { ...status, locked: false };
    if (op.kind === "list_tags") return ["Personal", "仕事"];
    if (op.kind === "list") {
      const query = String(op.query).toLowerCase();
      return taggedRows.filter((row) =>
        row.title.toLowerCase().includes(query),
      );
    }
    return null;
  });
  const user = userEvent.setup();
  render(<App />);
  const filter = await screen.findByRole("combobox", { name: "Filter by tag" });
  await user.click(screen.getByRole("button", { name: "Favorites" }));
  await user.selectOptions(filter, "仕事");
  await user.type(
    screen.getByRole("searchbox", { name: "Search records" }),
    "Work",
  );
  expect(
    await screen.findByRole("button", { name: /Work email/ }),
  ).toBeVisible();
  for (const title of ["Work notes", "Work calendar", "Photo library"])
    expect(
      screen.queryByRole("button", { name: new RegExp(title) }),
    ).not.toBeInTheDocument();

  await user.click(screen.getByRole("button", { name: "Clear tag" }));
  expect(filter).toHaveValue("");
  expect(filter).toHaveFocus();
  expect(screen.getByRole("button", { name: "Favorites" })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  expect(screen.getByRole("searchbox", { name: "Search records" })).toHaveValue(
    "Work",
  );
  expect(screen.getByRole("button", { name: /Work calendar/ })).toBeVisible();
  expect(screen.getByRole("option", { name: "仕事" })).toBeInTheDocument();
});

test("a pending old vault's tags cannot populate the new vault or its editor", async () => {
  let active = "personal";
  let started = 0;
  let resolveOld: (value: string[]) => void = () => {};
  const vaults = [
    { id: "personal", name: "My vault" },
    { id: "work", name: "Work vault" },
  ];
  call.mockImplementation(async (op) => {
    if (op.kind === "status")
      return {
        ...status,
        locked: false,
        vaultId: active,
        vaults,
        vaultName: vaults.find((vault) => vault.id === active)?.name,
      };
    if (op.kind === "list") return [];
    if (op.kind === "list_tags") {
      if (active === "work") return ["Workspace"];
      if (started++ === 0) return ["Private"];
      return new Promise<string[]>((resolve) => {
        resolveOld = resolve;
      });
    }
    if (op.kind === "switch_vault") active = String(op.id);
    return null;
  });
  const user = userEvent.setup();
  render(<App />);
  await user.selectOptions(
    await screen.findByRole("combobox", { name: "Filter by tag" }),
    "Private",
  );
  await user.click(screen.getByRole("button", { name: "Settings" }));
  await user.click(screen.getByRole("button", { name: /All records/ }));
  await waitFor(() => expect(started).toBe(2));
  await user.click(screen.getByRole("button", { name: /Switch vault/ }));
  await user.click(screen.getByRole("button", { name: "Work vault" }));
  await user.type(screen.getByLabelText("Master password"), "dummy password");
  await user.click(screen.getByRole("button", { name: "Unlock vault" }));
  await screen.findByRole("option", { name: "Workspace" });
  await act(async () => resolveOld(["Private", "Prior vault only"]));
  expect(screen.getByRole("combobox", { name: "Filter by tag" })).toHaveValue(
    "",
  );
  expect(
    screen.queryByRole("option", { name: "Private" }),
  ).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "+ New record" }));
  await user.type(screen.getByRole("combobox", { name: "Tags" }), "w");
  expect(
    within(screen.getByRole("listbox", { name: "Tag suggestions" })).getByRole(
      "option",
      { name: "Workspace" },
    ),
  ).toBeVisible();
  expect(screen.queryByText("Prior vault only")).not.toBeInTheDocument();
});

test("a tag catalog refresh clears a vanished filter without discarding an editor draft", async () => {
  let sync: () => void = () => {};
  vi.mocked(onVaultSynced).mockImplementation(async (callback) => {
    sync = callback;
    return () => {};
  });
  let tags = ["Old tag"];
  call.mockImplementation(async (op) => {
    if (op.kind === "status") return { ...status, locked: false };
    if (op.kind === "list_tags") return tags;
    if (op.kind === "list") return [];
    return null;
  });
  const user = userEvent.setup();
  render(<App />);
  const filter = await screen.findByRole("combobox", { name: "Filter by tag" });
  await user.selectOptions(filter, "Old tag");
  await user.click(screen.getByRole("button", { name: "+ New record" }));
  await user.type(screen.getByLabelText("Title"), "Draft title");
  const field = screen.getByRole("combobox", { name: "Tags" });
  await user.type(field, "New");

  tags = ["New tag"];
  act(sync);
  const suggestions = await screen.findByRole("listbox", {
    name: "Tag suggestions",
  });
  expect(
    await within(suggestions).findByRole("option", { name: "New tag" }),
  ).toBeVisible();
  expect(filter).toHaveValue("");
  expect(screen.getByLabelText("Title")).toHaveValue("Draft title");
  expect(field).toHaveValue("New");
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
        createdAt: 1700000000000,
        modifiedAt: 1700000000123,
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

test("backup replacement is optional and only a confirmed export updates the date", async () => {
  let lastBackupExport: number | null = null;
  let outcome = "recorded";
  call.mockImplementation(async (op) => {
    if (op.kind === "status")
      return { ...status, locked: false, lastBackupExport };
    if (op.kind === "list") return [];
    if (op.kind === "export") {
      if (outcome === "Cancelled" || outcome === "AlreadyExists") throw outcome;
      if (outcome === "recorded") lastBackupExport = 1700000000000;
      return outcome;
    }
    return null;
  });
  render(<App />);
  await userEvent.click(
    await screen.findByRole("button", { name: "Settings" }),
  );
  await userEvent.click(
    screen.getByRole("button", { name: "Backup & restore" }),
  );
  expect(
    screen.getByText("No successful export recorded."),
  ).toBeInTheDocument();
  const permission = screen.getByRole("checkbox", {
    name: "Allow replacing an existing encrypted backup",
  });
  const exportButton = screen.getByRole("button", {
    name: "Choose backup destination",
  });
  expect(permission).not.toBeChecked();
  await userEvent.click(exportButton);
  expect(call).toHaveBeenCalledWith({ kind: "export", replace: false });
  expect(
    await screen.findByText("Encrypted backup exported."),
  ).toBeInTheDocument();
  const date = new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "long",
  }).format(1700000000000);
  expect(screen.getByText(date)).toBeInTheDocument();

  await userEvent.click(permission);
  for (const [result, message] of [
    ["Cancelled", "Operation cancelled."],
    ["AlreadyExists", "That destination already exists."],
    ["unrecorded", "Backup saved. Last export time couldn’t be recorded."],
    [
      "unconfirmed",
      "Backup file was written, but saving could not be confirmed.",
    ],
  ]) {
    outcome = result;
    await userEvent.click(exportButton);
    expect(
      await screen.findByText(message, { exact: false }),
    ).toBeInTheDocument();
    expect(screen.getByText(date)).toBeInTheDocument();
  }
  expect(call).toHaveBeenCalledWith({ kind: "export", replace: true });
});

test("recovery in settings explains import and sends only the chosen records", async () => {
  const recoveredId = "77".repeat(16);
  let recoverError: string | null = "UnlockFailed";
  call.mockImplementation(async (op) => {
    if (op.kind === "status") return { ...status, locked: false };
    if (op.kind === "list") return [];
    if (op.kind === "recover" && recoverError) throw recoverError;
    if (op.kind === "recovery_list")
      return [
        { id: recoveredId, title: "Selected record", login: "sample-user" },
        { id: "88".repeat(16), title: "Other record", login: "" },
      ];
    return null;
  });
  render(<App />);
  await userEvent.click(
    await screen.findByRole("button", { name: "Settings" }),
  );
  await userEvent.click(
    screen.getByRole("button", { name: "Backup & restore" }),
  );
  for (const failure of ["UnlockFailed", "IntegrityFailed"]) {
    recoverError = failure;
    await userEvent.type(
      screen.getByLabelText("Backup master password"),
      "test password",
    );
    await userEvent.click(
      screen.getByRole("button", { name: "Choose encrypted backup" }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Check the backup password or choose another file.",
    );
    expect(
      screen.queryByRole("button", { name: "Import selected records" }),
    ).not.toBeInTheDocument();
  }
  recoverError = null;
  await userEvent.type(
    screen.getByLabelText("Backup master password"),
    "test password",
  );
  await userEvent.click(
    screen.getByRole("button", { name: "Choose encrypted backup" }),
  );
  await screen.findByRole("heading", { name: "Verified recovery copy" });
  expect(
    screen.getByText(/Selected records are added as new entries/),
  ).toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: /separate.*vault/i }),
  ).not.toBeInTheDocument();
  const importButton = screen.getByRole("button", {
    name: "Import selected records",
  });
  expect(importButton).toBeDisabled();
  await userEvent.click(
    screen.getByRole("checkbox", { name: /Selected record/ }),
  );
  await userEvent.click(importButton);
  expect(call).toHaveBeenCalledWith({
    kind: "recovery_import",
    ids: [recoveredId],
  });
  await userEvent.click(
    screen.getByRole("button", { name: "Close recovery copy" }),
  );
  await screen.findByRole("heading", { name: "Open recovery copy" });
});

test("unsupported development files produce a clear format message", async () => {
  call.mockImplementation(async (op) => {
    if (op.kind === "status") return status;
    throw "UnsupportedFormat";
  });
  render(<App />);
  await userEvent.type(
    await screen.findByLabelText("Master password"),
    "dummy password",
  );
  await userEvent.click(screen.getByRole("button", { name: "Unlock vault" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    /unsupported format/i,
  );
});

test("unlocked Settings contains Devices alongside General", async () => {
  call.mockImplementation(async (operation) => {
    if (operation.kind === "status") return { ...status, locked: false };
    if (operation.kind === "list") return [];
    return null;
  });
  vi.mocked(pairingRequest).mockResolvedValue({
    devices: [],
    interfaces: ["192.168.1.15"],
  });
  render(<App />);
  await userEvent.click(
    await screen.findByRole("button", { name: "Settings" }),
  );
  expect(screen.getByRole("button", { name: "General" })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  await userEvent.click(screen.getByRole("button", { name: "Devices" }));
  expect(
    await screen.findByRole("button", { name: "Pair a Device" }),
  ).toBeEnabled();
});

test("changing the master password validates confirmation and returns to unlock", async () => {
  let locked = false;
  call.mockClear();
  call.mockImplementation(async (operation) => {
    if (operation.kind === "status")
      return { ...status, locked, passwordChangeAvailable: !locked };
    if (operation.kind === "change_master_password") locked = true;
    if (operation.kind === "list") return [];
    return null;
  });
  render(<App />);
  await userEvent.click(
    await screen.findByRole("button", { name: "Settings" }),
  );
  await userEvent.type(
    screen.getByLabelText("Current master password"),
    "old sample",
  );
  await userEvent.type(
    screen.getByLabelText("New master password", { exact: true }),
    "new sample",
  );
  const confirmation = screen.getByLabelText("Confirm new master password");
  await userEvent.type(confirmation, "mismatched sample");
  await userEvent.click(
    screen.getByRole("button", { name: "Change master password" }),
  );
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "The master passwords do not match.",
  );
  expect(
    call.mock.calls.some(
      ([operation]) => operation.kind === "change_master_password",
    ),
  ).toBe(false);
  await userEvent.type(
    screen.getByLabelText("Current master password"),
    "old sample",
  );
  await userEvent.type(
    screen.getByLabelText("New master password", { exact: true }),
    "new sample",
  );
  await userEvent.type(
    screen.getByLabelText("Confirm new master password"),
    "new sample",
  );
  await userEvent.click(
    screen.getByRole("button", { name: "Change master password" }),
  );
  expect(call).toHaveBeenCalledWith({
    kind: "change_master_password",
    currentPassword: "old sample",
    newPassword: "new sample",
    confirmation: "new sample",
  });
  await screen.findByRole("button", { name: "Unlock vault" });
  expect(
    screen.getByRole("button", { name: "Restore vault from backup" }),
  ).toBeEnabled();
  expect(screen.getByRole("status")).toHaveTextContent(
    "Master password changed.",
  );
});

test("checkpoint recovery leaves records available and offers a path to backup and recovery", async () => {
  call.mockImplementation(async (operation) => {
    if (operation.kind === "status") {
      return {
        ...status,
        locked: false,
        readOnly: true,
        trackingIssue: "RecoveryRequired",
      };
    }
    if (operation.kind === "list") return [{ id: "1", title: "Offline login" }];
    return null;
  });
  render(<App />);
  expect(await screen.findByText("Offline login")).toBeVisible();
  expect(screen.queryByRole("button", { name: /new record/i })).toBeNull();
  await userEvent.click(
    screen.getByRole("button", { name: "Open Backup & Restore" }),
  );
  expect(
    screen.getByRole("region", { name: "Backup & restore" }),
  ).toBeVisible();
});

test("Devices shows the paired model, local pairing time, and missing legacy date", async () => {
  call.mockImplementation(async (operation) =>
    operation.kind === "status" ? { ...status, locked: false } : [],
  );
  vi.mocked(pairingRequest).mockResolvedValue({
    devices: [
      {
        id: "first",
        name: "Example Phone",
        pairedAt: Date.parse("2026-12-14T03:00:00Z"),
      },
      { id: "second", name: "Android phone", pairedAt: null },
    ],
    interfaces: [],
    ready: true,
  });
  render(<App />);
  await userEvent.click(
    await screen.findByRole("button", { name: "Settings" }),
  );
  await userEvent.click(screen.getByRole("button", { name: "Devices" }));
  expect(await screen.findByText("Example Phone")).toBeVisible();
  expect(
    screen.getByText((_, element) => element?.tagName === "TIME"),
  ).toHaveAttribute("datetime", "2026-12-14T03:00:00.000Z");
  expect(screen.getByText("Pairing date unavailable")).toBeVisible();
});

test("pairing confirmation discloses automatic backup and preparation takes no password", async () => {
  call.mockImplementation(async (operation) =>
    operation.kind === "status" ? { ...status, locked: false } : [],
  );
  const pairing = {
    devices: [{ id: "first", name: "Example Phone", pairedAt: null }],
    interfaces: [],
    ready: true,
  };
  vi.mocked(pairingRequest).mockImplementation(async (action) => {
    if (action.kind === "approve") {
      state = { ...pairing, transferPreparing: true };
    }
    return state;
  });
  let state: Awaited<ReturnType<typeof pairingRequest>> = {
    ...pairing,
    invitation: {
      phase: "confirm",
      code: "01234567",
      phone: "Example Phone",
      seconds: 60,
    },
  };
  render(<App />);
  await userEvent.click(
    await screen.findByRole("button", { name: "Settings" }),
  );
  await userEvent.click(screen.getByRole("button", { name: "Devices" }));
  expect(
    await screen.findByText(/will save an encrypted recovery backup/),
  ).toBeVisible();
  await userEvent.click(screen.getByRole("button", { name: "Codes match" }));
  expect(pairingRequest).toHaveBeenCalledWith({
    kind: "approve",
    code: "01234567",
  });
  expect(
    await screen.findByText(
      /saving and verifying the encrypted recovery backup/i,
    ),
  ).toBeVisible();
  expect(screen.queryByLabelText("Backup master password")).toBeNull();
  expect(
    screen.queryByRole("button", { name: "Select encrypted backup" }),
  ).toBeNull();
});

test("switch prompts hide records and cancelling before submission leaves the current vault unlocked", async () => {
  call.mockClear();
  call.mockImplementation(async (op) => {
    if (op.kind === "status")
      return {
        ...status,
        locked: false,
        vaultId: "personal",
        vaultName: "My vault",
        vaults: [
          { id: "personal", name: "My vault" },
          { id: "work", name: "Work vault" },
        ],
      };
    if (op.kind === "list")
      return [
        { id: "personal-entry", title: "Personal record", login: "sample" },
      ];
    return null;
  });
  const user = userEvent.setup();
  render(<App />);
  await screen.findByRole("button", { name: /Personal record/ });
  await user.click(screen.getByRole("button", { name: /Switch vault/ }));
  await user.click(screen.getByRole("button", { name: "Work vault" }));
  expect(
    screen.getByRole("heading", { name: "Unlock Work vault" }),
  ).toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: /Personal record/ }),
  ).not.toBeInTheDocument();
  expect(call).not.toHaveBeenCalledWith(
    expect.objectContaining({ kind: "switch_vault" }),
  );
  await user.click(screen.getByRole("button", { name: /Cancel switch/ }));
  await screen.findByRole("button", { name: /Personal record/ });
  expect(call).not.toHaveBeenCalledWith({ kind: "lock" });
});

test("switch submission clears the source view, a bad password stays locked, and retry opens the target", async () => {
  call.mockClear();
  let locked = false;
  let active = "personal";
  let submitted = 0;
  const vaults = [
    { id: "personal", name: "My vault" },
    { id: "work", name: "Work vault" },
  ];
  call.mockImplementation(async (op) => {
    if (op.kind === "status")
      return {
        ...status,
        locked,
        vaultId: active,
        vaultName: vaults.find((vault) => vault.id === active)!.name,
        vaults,
      };
    if (op.kind === "list")
      return [
        {
          id: active,
          title: active === "personal" ? "Personal record" : "Work record",
          login: "sample",
        },
      ];
    if (op.kind === "switch_vault") {
      submitted++;
      locked = true;
      if (op.password !== "good") throw "UnlockFailed";
      active = "work";
      locked = false;
    }
    return null;
  });
  const user = userEvent.setup();
  render(<App />);
  await screen.findByRole("button", { name: /Personal record/ });
  await user.click(screen.getByRole("button", { name: /Switch vault/ }));
  await user.click(screen.getByRole("button", { name: "Work vault" }));
  expect(submitted).toBe(0);
  expect(
    screen.getByRole("button", { name: /Cancel switch/ }),
  ).toBeInTheDocument();
  await user.type(screen.getByLabelText("Master password"), "bad");
  await user.click(screen.getByRole("button", { name: "Unlock vault" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Unable to unlock",
  );
  expect(
    screen.queryByRole("button", { name: /Cancel switch/ }),
  ).not.toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: /Personal record/ }),
  ).not.toBeInTheDocument();
  expect(
    screen.getByRole("button", { name: /Choose another vault/ }),
  ).toBeInTheDocument();
  await user.type(screen.getByLabelText("Master password"), "good");
  await user.click(screen.getByRole("button", { name: "Unlock vault" }));
  await screen.findByRole("button", { name: /Work record/ });
  expect(
    screen.queryByRole("button", { name: /Personal record/ }),
  ).not.toBeInTheDocument();
  expect(submitted).toBe(2);
});

test("auto-lock during a pending switch removes the unlocked return path", async () => {
  let locked = false;
  let lock: () => void = () => {};
  vi.mocked(onLocked).mockImplementation(async (callback) => {
    lock = callback;
    return () => {};
  });
  call.mockImplementation(async (op) => {
    if (op.kind === "status")
      return {
        ...status,
        locked,
        vaultId: "personal",
        vaultName: "My vault",
        vaults: [
          { id: "personal", name: "My vault" },
          { id: "work", name: "Work vault" },
        ],
      };
    if (op.kind === "list") return [];
    return null;
  });
  const user = userEvent.setup();
  render(<App />);
  await user.click(await screen.findByRole("button", { name: /Switch vault/ }));
  await user.click(screen.getByRole("button", { name: "Work vault" }));
  expect(
    screen.getByRole("button", { name: /Cancel switch/ }),
  ).toBeInTheDocument();
  locked = true;
  await act(async () => lock());
  expect(
    screen.queryByRole("button", { name: /Cancel switch/ }),
  ).not.toBeInTheDocument();
  await user.click(
    screen.getByRole("button", { name: /Choose another vault/ }),
  );
  await user.click(await screen.findByRole("button", { name: "My vault" }));
  expect(
    screen.getByRole("heading", { name: "Unlock My vault" }),
  ).toBeInTheDocument();
  expect(screen.queryByRole("navigation")).not.toBeInTheDocument();
});

test("the file picker can be cancelled and create submits a named vault", async () => {
  call.mockClear();
  let active = "personal";
  const vaults = [{ id: "personal", name: "My vault" }];
  call.mockImplementation(async (op) => {
    if (op.kind === "status")
      return {
        ...status,
        locked: false,
        vaultId: active,
        vaultName: vaults.find((vault) => vault.id === active)!.name,
        vaults,
      };
    if (op.kind === "pick_vault") throw "Cancelled";
    if (op.kind === "list") return [];
    if (op.kind === "create_vault") {
      active = "created";
      vaults.push({ id: active, name: String(op.name) });
    }
    return null;
  });
  const user = userEvent.setup();
  render(<App />);
  const dropdown = await screen.findByRole("button", { name: /Switch vault/ });
  await user.click(dropdown);
  await user.click(screen.getByRole("button", { name: "Open vault file…" }));
  expect(call).toHaveBeenCalledWith({ kind: "pick_vault", id: null });
  expect(
    screen.getByRole("heading", { name: "All records" }),
  ).toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();

  await user.click(dropdown);
  await user.click(screen.getByRole("button", { name: "Create vault…" }));
  await user.type(screen.getByLabelText("Vault name"), "Work vault");
  await user.type(
    screen.getByLabelText("New vault master password", { exact: true }),
    "work password",
  );
  await user.type(
    screen.getByLabelText("Confirm new vault master password"),
    "work password",
  );
  await user.click(screen.getByRole("button", { name: "Create vault" }));
  expect(call).toHaveBeenCalledWith({
    kind: "create_vault",
    name: "Work vault",
    password: "work password",
    confirmation: "work password",
    restore: false,
  });
  await screen.findByRole("button", { name: /Current vault Work vault/ });
  await screen.findByRole("heading", { name: "All records" });
});

test("a verified backup can be restored as a new named vault", async () => {
  call.mockClear();
  let restored = false;
  call.mockImplementation(async (op) => {
    if (op.kind === "status")
      return {
        ...status,
        locked: false,
        vaultId: restored ? "restored" : "personal",
        vaultName: restored ? "Recovered" : "My vault",
        vaults: [{ id: "personal", name: "My vault" }],
      };
    if (op.kind === "list") return [];
    if (op.kind === "recovery_list")
      return [{ id: "recovered", title: "Backup item", login: "example" }];
    if (op.kind === "create_vault") restored = true;
    return null;
  });
  const user = userEvent.setup();
  render(<App />);
  await user.click(await screen.findByRole("button", { name: "Settings" }));
  await user.click(screen.getByRole("button", { name: "Backup & restore" }));
  await user.type(
    screen.getByLabelText("Backup master password"),
    "backup password",
  );
  await user.click(
    screen.getByRole("button", { name: "Choose encrypted backup" }),
  );
  await user.click(
    await screen.findByRole("button", { name: "Restore as a new vault" }),
  );
  await user.type(screen.getByLabelText("Vault name"), "Recovered");
  await user.type(
    screen.getByLabelText("New vault master password", { exact: true }),
    "new password",
  );
  await user.type(
    screen.getByLabelText("Confirm new vault master password"),
    "new password",
  );
  await user.click(
    screen.getByRole("button", { name: "Restore and open vault" }),
  );
  expect(call).toHaveBeenCalledWith({
    kind: "create_vault",
    name: "Recovered",
    password: "new password",
    confirmation: "new password",
    restore: true,
  });
  await screen.findByRole("button", { name: /Current vault Recovered/ });
  await screen.findByRole("heading", { name: "All records" });
});

test("CSV import previews safe rows and commits only the selected valid rows", async () => {
  call.mockClear();
  call.mockImplementation(async (op) => {
    if (op.kind === "status")
      return { ...status, locked: false, csvImportAvailable: true };
    if (op.kind === "list") return [];
    if (op.kind === "csv_preview")
      return {
        draft: 7,
        fileName: "sample.csv",
        rows: [
          {
            row: 2,
            title: "Example mail",
            username: "alex",
            hasPassword: true,
          },
          { row: 3, error: "TitleRequired" },
          {
            row: 4,
            title: "Example forum",
            username: "example",
            hasPassword: false,
          },
        ],
      };
    if (op.kind === "csv_commit") return 1;
    return null;
  });
  const user = userEvent.setup();
  render(<App />);
  await user.click(await screen.findByRole("button", { name: "Settings" }));
  await user.click(screen.getByRole("button", { name: "Import" }));
  await user.click(screen.getByRole("button", { name: "Choose CSV file…" }));
  expect(await screen.findByText("Title required")).toBeInTheDocument();
  expect(
    screen.getByRole("checkbox", { name: "Row 3 cannot be imported" }),
  ).toBeDisabled();
  await user.click(screen.getByRole("checkbox", { name: /Include row 4/ }));
  await user.click(screen.getByRole("button", { name: "Import 1 record" }));
  expect(call).toHaveBeenCalledWith({
    kind: "csv_commit",
    draft: 7,
    rows: [2],
  });
  expect(
    await screen.findByText("1 record added to My vault."),
  ).toBeInTheDocument();
});

test("leaving CSV review releases the draft without importing", async () => {
  call.mockClear();
  call.mockImplementation(async (op) => {
    if (op.kind === "status")
      return { ...status, locked: false, csvImportAvailable: true };
    if (op.kind === "list") return [];
    if (op.kind === "csv_preview")
      return {
        draft: 11,
        fileName: "example.csv",
        rows: [
          { row: 2, title: "Example", username: "alex", hasPassword: true },
        ],
      };
    return null;
  });
  const user = userEvent.setup();
  render(<App />);
  await user.click(await screen.findByRole("button", { name: "Settings" }));
  await user.click(screen.getByRole("button", { name: "Import" }));
  await user.click(screen.getByRole("button", { name: "Choose CSV file…" }));
  await screen.findByRole("heading", { name: "Review CSV import" });
  await user.click(screen.getByRole("button", { name: "General" }));
  await waitFor(() =>
    expect(call).toHaveBeenCalledWith({ kind: "csv_cancel", draft: 11 }),
  );
  expect(call).not.toHaveBeenCalledWith(
    expect.objectContaining({ kind: "csv_commit" }),
  );
});

test("the Import tab explains why a vault set up for Wi-Fi sync is ineligible", async () => {
  call.mockClear();
  call.mockImplementation(async (op) => {
    if (op.kind === "status")
      return {
        ...status,
        locked: false,
        csvImportAvailable: false,
        csvImportError: "CsvSyncUnavailable",
      };
    if (op.kind === "list") return [];
    return null;
  });
  const user = userEvent.setup();
  render(<App />);
  await user.click(await screen.findByRole("button", { name: "Settings" }));
  await user.click(screen.getByRole("button", { name: "Import" }));
  expect(
    screen.getByText(/This vault has been set up for Wi-Fi sync/),
  ).toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: "Choose CSV file…" }),
  ).not.toBeInTheDocument();
});

test("favorites filter the active search and keyboard opens and copies a record", async () => {
  call.mockClear();
  let rows = [
    { id: "mail", title: "Example mail", login: "alex", favorite: true },
    { id: "forum", title: "Example forum", login: "sample", favorite: false },
  ];
  call.mockImplementation(async (op) => {
    if (op.kind === "status") return { ...status, locked: false };
    if (op.kind === "list")
      return rows.filter((row) =>
        row.title.toLowerCase().includes(String(op.query ?? "").toLowerCase()),
      );
    if (op.kind === "read")
      return {
        ...rows.find((row) => row.id === op.id),
        password: "example-password",
        website: "",
        notes: "",
        tags: [],
        createdAt: 1,
        modifiedAt: 1,
      };
    if (op.kind === "set_favorite") {
      rows = rows.map((row) =>
        row.id === op.id ? { ...row, favorite: Boolean(op.favorite) } : row,
      );
      return op.favorite;
    }
    return null;
  });
  const user = userEvent.setup();
  render(<App />);
  await screen.findByRole("button", { name: /Example forum/ });
  await user.click(screen.getByRole("button", { name: "Favorites" }));
  expect(
    screen.queryByRole("button", { name: /Example forum/ }),
  ).not.toBeInTheDocument();

  await user.keyboard("{Control>}f{/Control}");
  expect(
    screen.getByRole("searchbox", { name: "Search records" }),
  ).toHaveFocus();
  await user.keyboard("forum");
  await screen.findByText("No matching records.");
  await user.clear(screen.getByRole("searchbox", { name: "Search records" }));
  await screen.findByRole("button", { name: /Example mail/ });
  await user.keyboard("{ArrowDown}{Enter}");
  const heading = await screen.findByRole("heading", { name: "Example mail" });
  await waitFor(() => expect(heading).toHaveFocus());
  const copy = screen.getByRole("button", { name: "Copy username" });
  expect(copy).toHaveAttribute("title", "Copy username");
  const favorite = screen.getByRole("button", { name: "Favorite record" });
  expect(favorite).toHaveAttribute("aria-pressed", "true");
  expect(favorite).toHaveAttribute("title", "Remove from favorites");
  for (const name of [
    "Favorite record",
    "Edit record",
    "Delete record",
    "Copy username",
  ]) {
    await user.tab();
    expect(screen.getByRole("button", { name })).toHaveFocus();
  }
  await user.keyboard("{Enter}");
  expect(call).toHaveBeenCalledWith({
    kind: "copy",
    id: "mail",
    field: "login",
  });

  await user.click(screen.getByRole("button", { name: "Favorite record" }));
  expect(await screen.findByText(/No favorites yet/)).toBeInTheDocument();
  expect(
    screen.queryByRole("heading", { name: "Example mail" }),
  ).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Favorites" })).toHaveFocus();
});

test("backup reminder opens the export controls and remains due until an export succeeds", async () => {
  const week = 7 * 86_400_000;
  let dueAt = Date.now() - 1;
  let outcome = "Cancelled";
  call.mockImplementation(async (op) => {
    if (op.kind === "status")
      return { ...status, locked: false, backupReminder: { days: 7, dueAt } };
    if (op.kind === "list") return [];
    if (op.kind === "export") {
      if (outcome === "Cancelled" || outcome === "AlreadyExists") throw outcome;
      if (outcome === "recorded") dueAt = Date.now() + week;
      return outcome;
    }
    return null;
  });

  const user = userEvent.setup();
  render(<App />);
  const goToExport = await screen.findByRole("button", {
    name: "Go to backup export",
  });
  goToExport.focus();
  await user.keyboard("{Enter}");
  const exportButton = screen.getByRole("button", {
    name: "Choose backup destination",
  });
  expect(exportButton).toHaveFocus();
  expect(
    screen.getByText("Backup overdue", { exact: true }),
  ).toBeInTheDocument();
  for (const [result, message] of [
    ["Cancelled", "Operation cancelled."],
    [
      "AlreadyExists",
      "That destination already exists. Choose an unused file.",
    ],
    [
      "unconfirmed",
      "Backup file was written, but saving could not be confirmed.",
    ],
  ]) {
    outcome = result;
    await user.click(exportButton);
    expect(await screen.findByText(message)).toBeInTheDocument();
    expect(
      screen.getByText("Backup overdue", { exact: true }),
    ).toBeInTheDocument();
  }

  outcome = "recorded";
  await user.click(exportButton);
  await screen.findByText("Encrypted backup exported.");
  expect(screen.getByText("Next reminder")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: /^All records/ }));
  expect(
    screen.queryByRole("button", { name: "Go to backup export" }),
  ).not.toBeInTheDocument();
});

test("backup reminder preferences update only after saving and are hidden on the locked restore screen", async () => {
  let days = 0;
  let locked = false;
  let saveFails = false;
  call.mockImplementation(async (op) => {
    if (op.kind === "status")
      return {
        ...status,
        locked,
        backupReminder: {
          days,
          dueAt: days ? Date.now() + days * 86_400_000 : null,
        },
      };
    if (op.kind === "list") return [];
    if (op.kind === "set_backup_reminder") {
      if (saveFails) throw "BackupReminderUnavailable";
      days = Number(op.days);
    }
    if (op.kind === "lock") locked = true;
    return null;
  });
  const user = userEvent.setup();
  render(<App />);
  await user.click(await screen.findByRole("button", { name: "Settings" }));
  await user.click(screen.getByRole("button", { name: "Backup & restore" }));
  const frequency = () =>
    screen.getByRole("combobox", { name: "Reminder frequency" });
  const save = () => screen.getByRole("button", { name: "Save reminder" });
  expect(frequency()).toHaveValue("0");
  expect(save()).toBeDisabled();
  await user.selectOptions(frequency(), "14");
  expect(screen.getByText("Reminders are off.")).toBeInTheDocument();

  saveFails = true;
  await user.click(save());
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Couldn’t save backup reminders for this vault.",
  );
  expect(screen.getByText("Reminders are off.")).toBeInTheDocument();
  expect(save()).toBeEnabled();

  saveFails = false;
  await user.click(save());
  await screen.findByText("Next reminder");
  expect(call).toHaveBeenCalledWith({ kind: "set_backup_reminder", days: 14 });
  expect(save()).toBeDisabled();
  await user.selectOptions(frequency(), "0");
  await user.click(save());
  await screen.findByText("Reminders are off.");
  expect(call).toHaveBeenCalledWith({ kind: "set_backup_reminder", days: 0 });

  await user.click(screen.getByRole("button", { name: "Lock vault" }));
  await user.click(
    await screen.findByRole("button", { name: "Restore vault from backup" }),
  );
  expect(
    screen.queryByRole("heading", { name: "Backup reminders" }),
  ).not.toBeInTheDocument();
});

test("the app shows a backup reminder at the deadline and clears it when the active vault changes", async () => {
  const initialTime = new Date(2026, 11, 20, 9).getTime();
  const dueAt = initialTime + 5_000;
  const now = vi.spyOn(Date, "now").mockReturnValue(initialTime);
  let active = "personal";
  const vaults = [
    { id: "personal", name: "My vault" },
    { id: "work", name: "Work vault" },
  ];
  call.mockImplementation(async (op) => {
    if (op.kind === "status")
      return {
        ...status,
        locked: false,
        vaultId: active,
        vaults,
        vaultName: active === "personal" ? "My vault" : "Work vault",
        backupReminder:
          active === "personal" ? { days: 7, dueAt } : { days: 0, dueAt: null },
      };
    if (op.kind === "list") return [];
    if (op.kind === "switch_vault") active = String(op.id);
    return null;
  });
  try {
    const user = userEvent.setup();
    render(<App />);
    await screen.findByRole("button", { name: "+ New record" });
    const shortcut = () =>
      screen.queryByRole("button", { name: "Go to backup export" });
    expect(shortcut()).not.toBeInTheDocument();
    now.mockReturnValue(dueAt - 1);
    act(() => window.dispatchEvent(new Event("focus")));
    expect(shortcut()).not.toBeInTheDocument();
    now.mockReturnValue(dueAt);
    act(() => window.dispatchEvent(new Event("focus")));
    expect(shortcut()).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Switch vault/ }));
    await user.click(screen.getByRole("button", { name: "Work vault" }));
    expect(shortcut()).not.toBeInTheDocument();
    await user.type(screen.getByLabelText("Master password"), "test password");
    await user.click(screen.getByRole("button", { name: "Unlock vault" }));
    await screen.findByRole("button", {
      name: "Switch vault. Current vault Work vault",
    });
    expect(shortcut()).not.toBeInTheDocument();
  } finally {
    now.mockRestore();
  }
});

test("Chrome setup requires desktop approval and can revoke the connected profile", async () => {
  call.mockImplementation(async ({ kind }) => {
    if (kind === "status")
      return { ...status, locked: false, browserAutofillSupported: true };
    if (kind === "list") return [];
    return null;
  });
  const bridge = vi.mocked(browserRequest);
  bridge.mockClear();
  let accepting = false;
  let connected = false;
  bridge.mockImplementation(async (kind, code) => {
    if (kind === "setup") accepting = true;
    if (kind === "approve") {
      expect(code).toBe("483 271");
      connected = true;
      accepting = false;
    }
    if (kind === "disconnect") connected = false;
    return {
      available: true,
      accepting,
      connected,
      code: accepting ? "483 271" : null,
    };
  });
  const user = userEvent.setup();
  render(<App />);
  await user.click(await screen.findByRole("button", { name: "Settings" }));
  await user.click(screen.getByRole("button", { name: "Browser" }));
  expect(bridge.mock.calls.map(([kind]) => kind)).toEqual(["status"]);
  await user.click(
    await screen.findByRole("button", { name: "Set up Chrome autofill" }),
  );
  expect(await screen.findByLabelText("Connection code")).toHaveTextContent(
    "483 271",
  );
  expect(bridge).not.toHaveBeenCalledWith("approve", expect.anything());
  await user.click(screen.getByRole("button", { name: "Approve connection" }));
  await screen.findByText("Connected on this computer");
  await user.click(screen.getByRole("button", { name: "Disconnect" }));
  await screen.findByText("Chrome autofill is off.");
  expect(bridge).toHaveBeenCalledWith("disconnect", undefined);
});

test("a cancelled Touch ID prompt refreshes the session and leaves password unlock available", async () => {
  call.mockClear();
  let locked = true;
  let epoch = 0;
  call.mockImplementation(async ({ kind, password }) => {
    if (kind === "status")
      return { ...status, locked, epoch, touchIdEnabledInBuild: true };
    if (kind === "unlock") {
      expect(password).toBe("dummy master password");
      expect(epoch).toBe(1);
      locked = false;
    }
    if (kind === "list") return [];
    return null;
  });
  vi.mocked(touchIdStatus).mockResolvedValue({
    supported: true,
    available: true,
    enabled: true,
  });
  vi.mocked(touchIdRequest).mockImplementationOnce(async () => {
    epoch++;
    throw "TouchIdCancelled";
  });
  const user = userEvent.setup();
  render(<App />);
  await user.click(
    await screen.findByRole("button", { name: "Unlock with Touch ID" }),
  );
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Touch ID cancelled.",
  );
  await user.type(
    screen.getByLabelText("Master password"),
    "dummy master password",
  );
  await user.click(screen.getByRole("button", { name: "Unlock vault" }));
  await screen.findByRole("button", { name: "+ New record" });
});

test("an opted-in macOS build without provisioning shows Touch ID as unavailable", async () => {
  call.mockImplementation(async ({ kind }) => {
    if (kind === "status")
      return { ...status, locked: false, touchIdEnabledInBuild: true };
    if (kind === "list") return [];
    return null;
  });
  vi.mocked(touchIdStatus).mockResolvedValue({
    supported: false,
    available: false,
    enabled: false,
  });
  render(<App />);
  await userEvent.click(
    await screen.findByRole("button", { name: "Settings" }),
  );
  expect(
    await screen.findByText("Touch ID is unavailable in this build."),
  ).toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: "Set up Touch ID" }),
  ).not.toBeInTheDocument();
});

test("a release build uses password unlock and hides Touch ID in Settings and vault switching", async () => {
  const touchStatus = vi.mocked(touchIdStatus);
  touchStatus.mockClear();
  let locked = true;
  call.mockImplementation(async (op) => {
    if (op.kind === "status")
      return {
        ...status,
        locked,
        touchIdEnabledInBuild: false,
        vaultId: "personal",
        vaultName: "My vault",
        vaults: [
          { id: "personal", name: "My vault" },
          { id: "work", name: "Work vault" },
        ],
      };
    if (op.kind === "unlock") locked = false;
    if (op.kind === "list") return [];
    return null;
  });
  const user = userEvent.setup();
  render(<App />);
  const unlock = await screen.findByRole("button", { name: "Unlock vault" });
  expect(
    screen.queryByRole("button", { name: "Unlock with Touch ID" }),
  ).not.toBeInTheDocument();
  await user.type(screen.getByLabelText("Master password"), "dummy password");
  await user.click(unlock);

  await user.click(await screen.findByRole("button", { name: "Settings" }));
  expect(screen.queryByRole("heading", { name: "Touch ID unlock" })).toBeNull();
  await user.click(screen.getByRole("button", { name: /Switch vault/ }));
  await user.click(screen.getByRole("button", { name: "Work vault" }));
  await screen.findByRole("heading", { name: "Unlock Work vault" });
  expect(screen.getByLabelText("Master password")).toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: "Unlock with Touch ID" }),
  ).not.toBeInTheDocument();
  expect(touchStatus).not.toHaveBeenCalled();
});

const reusedRecords = [
  { id: "01".repeat(16), title: "Personal email" },
  { id: "02".repeat(16), title: "Photo library" },
];

test("Password age sorts dated records, keeps unknown dates separate, and opens record details", async () => {
  const ageRows = [
    {
      id: "work",
      title: "Work email",
      passwordDate: { kind: "updated", at: 1700000001000 },
    },
    { id: "archive", title: "Archived mailbox", passwordDate: null },
    {
      id: "photos",
      title: "Photo library",
      passwordDate: { kind: "tracked_since", at: 1700000000000 },
    },
  ];
  let sync = () => {};
  vi.mocked(onVaultSynced).mockImplementation(async (callback) => {
    sync = callback;
    return () => {};
  });
  const scan = vi.fn(() => ageRows);
  call.mockImplementation(async ({ kind }) => {
    if (kind === "status") return { ...status, locked: false };
    if (kind === "list" || kind === "list_tags" || kind === "password_reuse")
      return [];
    if (kind === "password_age") return scan();
    if (kind === "read")
      return {
        ...ageRows[0],
        login: "",
        website: "",
        notes: "",
        tags: [],
        password: "dummy",
        createdAt: 1700000000000,
        modifiedAt: 1700000003000,
      };
    return null;
  });
  const user = userEvent.setup();
  render(<App />);
  await user.click(
    await screen.findByRole("button", { name: "Password Health" }),
  );
  await user.click(screen.getByRole("button", { name: "Password age" }));
  await screen.findByRole("button", { name: "Open Photo library" });
  const order = () =>
    screen
      .getAllByRole("button", {
        name: /^Open (Work email|Photo library|Archived mailbox)$/,
      })
      .map((button) => button.getAttribute("aria-label"));
  expect(order()).toEqual([
    "Open Photo library",
    "Open Work email",
    "Open Archived mailbox",
  ]);
  expect(
    within(screen.getByRole("region", { name: "Date unavailable" })).getByText(
      "Unknown",
    ),
  ).toBeVisible();
  const sort = screen.getByRole("combobox", { name: "Sort by" });
  await user.selectOptions(sort, "newest");
  expect(order()).toEqual([
    "Open Work email",
    "Open Photo library",
    "Open Archived mailbox",
  ]);
  act(sync);
  await screen.findByRole("button", { name: "Open Work email" });
  expect(scan).toHaveBeenCalledTimes(2);
  expect(screen.getByRole("button", { name: "Password age" })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  expect(screen.getByRole("combobox", { name: "Sort by" })).toHaveValue(
    "newest",
  );

  await user.click(screen.getByRole("button", { name: "Open Work email" }));
  await screen.findByRole("heading", { name: "Work email" });
  const date = screen.getByText("Saved password updated").closest("div")!;
  expect(date.querySelector("time")).toHaveAttribute(
    "datetime",
    "2023-11-14T22:13:21.000Z",
  );
});

test("Password age discards a report that finishes after locking", async () => {
  let locked = false;
  let resolveScan: (value: unknown) => void = () => {};
  call.mockImplementation(async ({ kind }) => {
    if (kind === "status") return { ...status, locked };
    if (kind === "list" || kind === "list_tags" || kind === "password_reuse")
      return [];
    if (kind === "password_age")
      return new Promise((resolve) => {
        resolveScan = resolve;
      });
    if (kind === "lock") locked = true;
    return null;
  });
  const user = userEvent.setup();
  render(<App />);
  await user.click(
    await screen.findByRole("button", { name: "Password Health" }),
  );
  await user.click(screen.getByRole("button", { name: "Password age" }));
  await screen.findByText("Checking saved password dates…");
  await user.click(screen.getByRole("button", { name: "Lock vault" }));
  await screen.findByRole("button", { name: "Unlock vault" });
  await act(async () =>
    resolveScan([
      { id: "private", title: "Prior vault title", passwordDate: null },
    ]),
  );
  expect(screen.queryByText("Prior vault title")).not.toBeInTheDocument();
});

const weakFindings = [
  { ...reusedRecords[0], reasons: ["common", "very_short"] },
];

test.each(["reuse", "weak"] as const)(
  "Password Health %s opens a record by keyboard and rechecks after an edit",
  async (view) => {
    let password = "dummy shared password";
    call.mockImplementation(async (op) => {
      if (op.kind === "status") return { ...status, locked: false };
      if (op.kind === "list")
        return reusedRecords.map((row) => ({ ...row, login: "" }));
      if (op.kind === "password_reuse")
        return view === "reuse" && password === "dummy shared password"
          ? [reusedRecords]
          : [];
      if (op.kind === "weak_passwords")
        return password === "dummy shared password" ? weakFindings : [];
      if (op.kind === "read")
        return {
          ...reusedRecords[0],
          createdAt: 1700000000000,
          modifiedAt: 1700000000123,
          login: "",
          password,
          notes: "",
          tags: [],
          website: "",
        };
      if (op.kind === "save") {
        password = (op.record as { password: string }).password;
        return op.id;
      }
      return null;
    });

    const user = userEvent.setup();
    render(<App />);
    await user.click(
      await screen.findByRole("button", { name: "Password Health" }),
    );
    if (view === "weak") {
      await user.click(screen.getByRole("button", { name: "Weak passwords" }));
      expect(await screen.findByText("Common password")).toBeVisible();
      expect(screen.getByText("Very short password")).toBeVisible();
    } else {
      expect(
        await screen.findByText("2 records share 1 password."),
      ).toBeVisible();
    }
    expect(screen.queryByText("dummy shared password")).not.toBeInTheDocument();
    screen.getByRole("button", { name: "Open Personal email" }).focus();
    await user.keyboard("{Enter}");
    expect(
      await screen.findByRole("heading", { name: "Personal email" }),
    ).toHaveFocus();
    await user.click(screen.getByRole("button", { name: "Edit record" }));
    await user.clear(screen.getByLabelText("Password"));
    await user.type(screen.getByLabelText("Password"), "dummy replacement");
    await user.click(screen.getByRole("button", { name: "Save record" }));
    await screen.findByText("Record saved.");

    await user.click(screen.getByRole("button", { name: "Password Health" }));
    if (view === "weak")
      await user.click(screen.getByRole("button", { name: "Weak passwords" }));
    expect(
      await screen.findByText(
        view === "weak"
          ? "No passwords flagged by these checks."
          : "No reused passwords found.",
      ),
    ).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Open Personal email" }),
    ).not.toBeInTheDocument();
  },
);

test.each([
  ["reuse", "lock"],
  ["reuse", "switch"],
  ["weak", "lock"],
  ["weak", "switch"],
] as const)(
  "Password Health %s discards a late result after a vault %s",
  async (view, transition) => {
    const scan = view === "weak" ? "weak_passwords" : "password_reuse";
    let lock: () => void = () => {};
    vi.mocked(onLocked).mockImplementation(async (callback) => {
      lock = callback;
      return () => {};
    });
    let resolveScan: (value: unknown) => void = () => {};
    let locked = false;
    let active = "personal";
    const vaults = [
      { id: "personal", name: "My vault" },
      { id: "work", name: "Work vault" },
    ];
    call.mockImplementation(async (op) => {
      if (op.kind === "status")
        return {
          ...status,
          locked,
          vaultId: active,
          vaultName: active === "personal" ? "My vault" : "Work vault",
          vaults,
        };
      if (op.kind === "list") return [];
      if (op.kind === scan && active === "personal")
        return new Promise((resolve) => {
          resolveScan = resolve;
        });
      if (op.kind === "password_reuse" || op.kind === "weak_passwords")
        return [];
      if (op.kind === "switch_vault") active = String(op.id);
      return null;
    });

    const user = userEvent.setup();
    render(<App />);
    await user.click(
      await screen.findByRole("button", { name: "Password Health" }),
    );
    if (view === "weak")
      await user.click(screen.getByRole("button", { name: "Weak passwords" }));
    expect(
      await screen.findByText(
        view === "weak"
          ? "Checking saved passwords…"
          : "Checking for reused passwords…",
      ),
    ).toBeVisible();
    if (transition === "lock") {
      locked = true;
      act(lock);
      await screen.findByRole("button", { name: "Unlock vault" });
    } else {
      await user.click(screen.getByRole("button", { name: /Switch vault/ }));
      await user.click(screen.getByRole("button", { name: "Work vault" }));
      await user.type(
        screen.getByLabelText("Master password"),
        "dummy password",
      );
      await user.click(screen.getByRole("button", { name: "Unlock vault" }));
      await screen.findByRole("button", {
        name: "Switch vault. Current vault Work vault",
      });
      await user.click(screen.getByRole("button", { name: "Password Health" }));
      if (view === "weak")
        await user.click(
          screen.getByRole("button", { name: "Weak passwords" }),
        );
      await screen.findByText(
        view === "weak"
          ? "No passwords flagged by these checks."
          : "No reused passwords found.",
      );
    }
    await act(async () =>
      resolveScan(
        view === "weak"
          ? [{ ...reusedRecords[0], reasons: ["common"] }]
          : [reusedRecords],
      ),
    );
    expect(screen.queryByText("Personal email")).not.toBeInTheDocument();
  },
);

test.each(["reuse", "weak"] as const)(
  "Password Health %s recovers from a scan error and refreshes after sync",
  async (view) => {
    const weak = view === "weak";
    let sync: () => void = () => {};
    vi.mocked(onVaultSynced).mockImplementation(async (callback) => {
      sync = callback;
      return () => {};
    });
    const scan = vi
      .fn()
      .mockRejectedValueOnce("Busy")
      .mockResolvedValueOnce(weak ? weakFindings : [reusedRecords])
      .mockResolvedValueOnce([]);
    call.mockImplementation(async ({ kind }) => {
      if (kind === "status") return { ...status, locked: false };
      if (kind === "list") return [];
      if (kind === (weak ? "weak_passwords" : "password_reuse")) return scan();
      if (kind === "password_reuse") return [];
      return null;
    });
    const user = userEvent.setup();
    render(<App />);
    await user.click(
      await screen.findByRole("button", { name: "Password Health" }),
    );
    if (weak)
      await user.click(screen.getByRole("button", { name: "Weak passwords" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      weak
        ? "Couldn’t check saved passwords."
        : "Couldn’t check for reused passwords.",
    );
    await user.click(screen.getByRole("button", { name: "Try again" }));
    await screen.findByRole("button", { name: "Open Personal email" });
    act(sync);
    expect(
      await screen.findByText(
        weak
          ? "No passwords flagged by these checks."
          : "No reused passwords found.",
      ),
    ).toBeVisible();
    expect(scan).toHaveBeenCalledTimes(3);
  },
);
