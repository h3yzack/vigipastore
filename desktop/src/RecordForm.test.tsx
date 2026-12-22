import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import RecordForm from "./RecordForm";
import type { VaultRecord } from "./types";

it("submits only editable fields and preserves untouched tags", () => {
  const fields = {
    title: "Example",
    login: "dummy",
    password: "example",
    website: "",
    notes: "",
    tags: ["a,b", " spaced "],
  };
  const initial: VaultRecord = {
    id: "record",
    ...fields,
    createdAt: 1000,
    modifiedAt: 2000,
  };
  const save = vi.fn();
  render(
    <RecordForm
      initial={initial}
      onSave={save}
      onCancel={() => {}}
      busy={false}
    />,
  );
  fireEvent.click(screen.getByRole("button", { name: "Save record" }));
  expect(save).toHaveBeenCalledWith(fields);
});

it("adds suggestions by keyboard and preserves exact stored tags alongside typed and pasted tags", async () => {
  const initial = {
    id: "record",
    title: "Example",
    login: "",
    password: "",
    website: "",
    notes: "",
    tags: ["a,b", " spaced ", "Remove me"],
  };
  const user = userEvent.setup();
  const save = vi.fn();
  render(
    <RecordForm
      initial={initial}
      tagOptions={["a,b", "Équipe", "Études"]}
      onSave={save}
      onCancel={() => {}}
      busy={false}
    />,
  );
  const field = screen.getByRole("combobox", { name: "Tags" });
  await user.type(field, "é");
  expect(screen.getByRole("option", { name: "Équipe" })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  await user.keyboard("{ArrowDown}{Enter}");
  expect(
    screen.getByRole("button", { name: "Remove tag Études" }),
  ).toBeInTheDocument();
  expect(save).not.toHaveBeenCalled();
  await user.type(field, "é{Escape}");
  expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
  await user.clear(field);
  await user.paste("Trips, 京都");
  await user.click(
    screen.getByRole("button", { name: "Remove tag Remove me" }),
  );
  await user.click(screen.getByRole("button", { name: "Save record" }));
  expect(save).toHaveBeenCalledWith(
    expect.objectContaining({
      tags: ["a,b", " spaced ", "Études", "Trips", "京都"],
    }),
  );
});
