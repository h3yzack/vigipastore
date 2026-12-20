import { useEffect, useRef, useState } from "react";
import type { VaultOption } from "./types";

export default function VaultSwitcher({
  name,
  current,
  vaults,
  disabled,
  creationEnabled,
  openRequested,
  choose,
  create,
  open,
}: {
  name: string;
  current?: string;
  vaults: VaultOption[];
  disabled: boolean;
  creationEnabled: boolean;
  openRequested: number;
  choose: (vault: VaultOption) => void;
  create: () => void;
  open: () => void;
}) {
  const [expanded, setExpanded] = useState(false);
  const wrapper = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!expanded) return;
    const dismiss = (event: PointerEvent) => {
      if (!wrapper.current?.contains(event.target as Node)) setExpanded(false);
    };
    document.addEventListener("pointerdown", dismiss);
    return () => document.removeEventListener("pointerdown", dismiss);
  }, [expanded]);

  useEffect(() => {
    if (openRequested) {
      trigger.current?.focus();
      setExpanded(true);
    }
  }, [openRequested]);

  return (
    <div
      className="vault-control"
      ref={wrapper}
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget))
          setExpanded(false);
      }}
      onKeyDown={(event) => {
        if (event.key === "Escape" && expanded) {
          event.preventDefault();
          setExpanded(false);
          trigger.current?.focus();
        }
      }}
    >
      <button
        ref={trigger}
        className="vault-picker"
        type="button"
        aria-expanded={expanded}
        aria-controls="vault-dropdown"
        aria-label={`Switch vault. Current vault ${name}`}
        disabled={disabled}
        onClick={() => setExpanded((previous) => !previous)}
      >
        <span>{name}</span>
        <span aria-hidden="true">⌄</span>
      </button>
      <div id="vault-dropdown" className="vault-dropdown" hidden={!expanded}>
        {vaults.length > 0 && (
          <ul className="vault-options" aria-label="Known vaults">
            {vaults.map((vault) => (
              <li key={vault.id}>
                <button
                  type="button"
                  aria-current={current === vault.id ? "true" : undefined}
                  onClick={() => {
                    setExpanded(false);
                    choose(vault);
                  }}
                >
                  <span aria-hidden="true">
                    {current === vault.id ? "✓" : "▣"}
                  </span>
                  <span>
                    {vault.name}
                    {vault.missing && <small>File missing</small>}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
        <div className="vault-dropdown-actions">
          {creationEnabled && (
            <button
              type="button"
              onClick={() => {
                setExpanded(false);
                create();
              }}
            >
              <span aria-hidden="true">+</span>
              <span>Create vault…</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => {
              setExpanded(false);
              open();
            }}
          >
            <span aria-hidden="true">↗</span>
            <span>Open vault file…</span>
          </button>
        </div>
      </div>
    </div>
  );
}
