import { useState } from "react";
import type { RecordInput } from "./types";
export const emptyRecord = {
  id: "",
  title: "",
  login: "",
  password: "",
  website: "",
  notes: "",
  tags: [] as string[],
};
export default function RecordForm({
  initial,
  onSave,
  onCancel,
  busy,
}: {
  initial: RecordInput & { id: string };
  onSave: (record: RecordInput) => void;
  onCancel: () => void;
  busy: boolean;
}) {
  const [record, setRecord] = useState(initial);
  const [tags, setTags] = useState(initial.tags.join(", "));
  return (
    <form
      className="editor"
      onSubmit={(e) => {
        e.preventDefault();
        onSave({
          title: record.title,
          login: record.login,
          password: record.password,
          website: record.website,
          notes: record.notes,
          tags:
            tags === initial.tags.join(", ")
              ? initial.tags
              : tags
                  .split(",")
                  .map((s) => s.trim())
                  .filter(Boolean),
        });
      }}
    >
      <h2>{initial.id ? "Edit record" : "New record"}</h2>
      {(["title", "login", "password", "website"] as const).map((field) => (
        <label key={field}>
          {
            {
              title: "Title",
              login: "Username",
              password: "Password",
              website: "Website",
            }[field]
          }
          <input
            disabled={busy}
            autoFocus={field === "title"}
            required={field === "title"}
            maxLength={field === "title" ? 4096 : 65536}
            type={field === "password" ? "password" : "text"}
            autoComplete="off"
            value={record[field]}
            onChange={(e) => setRecord({ ...record, [field]: e.target.value })}
          />
        </label>
      ))}
      <label>
        Notes
        <textarea
          disabled={busy}
          value={record.notes}
          maxLength={262144}
          onChange={(e) => setRecord({ ...record, notes: e.target.value })}
        />
      </label>
      <label>
        Tags, separated by commas
        <input
          disabled={busy}
          value={tags}
          maxLength={8192}
          onChange={(e) => setTags(e.target.value)}
        />
      </label>
      <div className="actions">
        <button className="primary" disabled={busy}>
          Save record
        </button>
        <button type="button" disabled={busy} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}
