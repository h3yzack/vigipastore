import { render, screen, within } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import Details from "./RecordDetails";

test("record dates are read-only, locally formatted and retain exact UTC values", () => {
  const formatter = vi.spyOn(Intl, "DateTimeFormat");
  render(
    <Details
      record={{
        id: "11".repeat(16),
        title: "Example",
        login: "",
        password: "",
        website: "",
        notes: "",
        tags: [],
        createdAt: 1700000000000,
        modifiedAt: 1700000000123,
      }}
      copy={() => {}}
    />,
  );
  const created = screen.getByText("Created").closest("div")!;
  const modified = screen.getByText("Last modified").closest("div")!;
  expect(created.querySelector("time")).toHaveAttribute(
    "datetime",
    "2023-11-14T22:13:20.000Z",
  );
  expect(modified.querySelector("time")).toHaveAttribute(
    "datetime",
    "2023-11-14T22:13:20.123Z",
  );
  expect(created.querySelector("time")!.textContent).not.toBe(
    "2023-11-14T22:13:20.000Z",
  );
  expect(within(created).queryByRole("textbox")).not.toBeInTheDocument();
  expect(within(modified).queryByRole("textbox")).not.toBeInTheDocument();
  expect(formatter).toHaveBeenCalledWith(undefined, {
    dateStyle: "medium",
    timeStyle: "long",
  });
});
