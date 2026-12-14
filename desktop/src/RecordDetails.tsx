import { useState } from "react";
import type { VaultRecord } from "./types";
import LocalDateTime from "./LocalDateTime";

export default function Details({
  record,
  copy,
}: {
  record: VaultRecord;
  copy: (field: string) => void;
}) {
  const [reveal, setReveal] = useState(false);
  return (
    <div className="record-fields">
      <label>
        Website<div className="field-value">{record.website || "—"}</div>
      </label>
      <label>
        Username
        <div className="field-value">
          <span>{record.login || "—"}</span>
          <button aria-label="Copy username" onClick={() => copy("login")}>
            Copy
          </button>
        </div>
      </label>
      <label>
        Password
        <div className="field-value">
          <span className="password-value">
            {reveal ? record.password : "••••••••••••••••"}
          </span>
          <button
            aria-label={reveal ? "Hide password" : "Reveal password"}
            onClick={() => setReveal(!reveal)}
          >
            {reveal ? "Hide" : "Reveal"}
          </button>
          <button aria-label="Copy password" onClick={() => copy("password")}>
            Copy
          </button>
        </div>
        <small>Copied secrets clear after 30 seconds if unchanged.</small>
      </label>
      <label>
        Tags
        <div className="tags">
          {record.tags.map((tag, i) => (
            <span key={i}>{tag}</span>
          ))}
        </div>
      </label>
      <label>
        Notes<div className="field-value notes">{record.notes || "—"}</div>
      </label>
      <dl className="record-dates">
        <div>
          <dt>Created</dt>
          <dd>
            <LocalDateTime value={record.createdAt} />
          </dd>
        </div>
        <div>
          <dt>Last modified</dt>
          <dd>
            <LocalDateTime value={record.modifiedAt} />
          </dd>
        </div>
      </dl>
    </div>
  );
}
