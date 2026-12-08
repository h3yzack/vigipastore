import { fireEvent, render, screen } from "@testing-library/react";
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
