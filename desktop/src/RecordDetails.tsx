import { useState } from "react";
import type { VaultRecord } from "./types";
import LocalDateTime from "./LocalDateTime";
import RecordIconButton from "./RecordIconButton";
import { passwordDateLabel } from "./passwordDate";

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
          <RecordIconButton
            icon="copy"
            label="Copy username"
            onClick={() => copy("login")}
          />
        </div>
      </label>
      <label>
        Password
        <div className="field-value">
          <span className="password-value">
            {reveal ? record.password : "••••••••••••••••"}
          </span>
          <RecordIconButton
            icon={reveal ? "hide" : "reveal"}
            label={reveal ? "Hide password" : "Reveal password"}
            onClick={() => setReveal((shown) => !shown)}
          />
          <RecordIconButton
            icon="copy"
            label="Copy password"
            onClick={() => copy("password")}
          />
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
        {record.password && (
          <div>
            <dt>{passwordDateLabel(record.passwordDate)}</dt>
            <dd>
              {record.passwordDate ? (
                <LocalDateTime value={record.passwordDate.at} />
              ) : (
                "Unknown"
              )}
            </dd>
          </div>
        )}
      </dl>
    </div>
  );
}
