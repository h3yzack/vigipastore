import { useEffect, useRef, type KeyboardEvent, type Ref } from "react";
import type { Summary } from "./types";

export default function RecordQuickAccess({
  rows,
  query,
  changeQuery,
  ready,
  favoritesOnly,
  changeFilter,
  favoritesButton,
  tagOptions,
  activeTag,
  changeTag,
  selected,
  isReadOnly,
  busy,
  shortcutsBlocked,
  open,
}: {
  rows: Summary[];
  query: string;
  changeQuery: (query: string) => void;
  ready: boolean;
  favoritesOnly: boolean;
  changeFilter: (favorites: boolean) => void;
  favoritesButton: Ref<HTMLButtonElement>;
  tagOptions: string[];
  activeTag: string;
  changeTag: (tag: string) => void;
  selected?: string;
  isReadOnly?: boolean;
  busy: boolean;
  shortcutsBlocked: boolean;
  open: (row: Summary, fromKeyboard: boolean) => void;
}) {
  const search = useRef<HTMLInputElement>(null);
  const tagFilter = useRef<HTMLSelectElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const shortcut = navigator.platform.includes("Mac") ? "⌘F" : "Ctrl+F";

  useEffect(() => {
    const focusSearch = (event: globalThis.KeyboardEvent) => {
      if (
        shortcutsBlocked ||
        busy ||
        event.defaultPrevented ||
        event.isComposing ||
        !(event.metaKey || event.ctrlKey) ||
        event.altKey ||
        event.shiftKey ||
        event.key.toLowerCase() !== "f"
      )
        return;
      event.preventDefault();
      search.current?.focus();
      search.current?.select();
    };
    window.addEventListener("keydown", focusSearch);
    return () => window.removeEventListener("keydown", focusSearch);
  }, [busy, shortcutsBlocked]);

  const navigate = (event: KeyboardEvent<HTMLElement>) => {
    if (
      shortcutsBlocked ||
      busy ||
      event.nativeEvent.isComposing ||
      event.altKey ||
      event.ctrlKey ||
      event.metaKey ||
      event.shiftKey
    )
      return;
    const { key, target } = event;
    if (key === "Escape" && target !== search.current) {
      event.preventDefault();
      search.current?.focus();
      return;
    }
    if (!ready || !rows.length) return;
    if (key === "Enter" && target === search.current) {
      event.preventDefault();
      open(rows[0], true);
      return;
    }
    if (key !== "ArrowUp" && key !== "ArrowDown") return;
    const buttons = [
      ...(list.current?.querySelectorAll<HTMLButtonElement>(".record-row") ??
        []),
    ];
    const current = buttons.indexOf(target as HTMLButtonElement);
    const next =
      current < 0
        ? key === "ArrowDown"
          ? 0
          : buttons.length - 1
        : Math.max(
            0,
            Math.min(
              buttons.length - 1,
              current + (key === "ArrowDown" ? 1 : -1),
            ),
          );
    event.preventDefault();
    buttons[next]?.focus();
  };

  return (
    <>
      <label className="search records-search">
        <span className="sr-only">Search records</span>
        <input
          ref={search}
          type="search"
          placeholder="Search records"
          value={query}
          maxLength={1024}
          disabled={busy}
          aria-keyshortcuts="Meta+F Control+F"
          onChange={(event) => changeQuery(event.target.value)}
          onKeyDown={navigate}
        />
        <kbd className="records-search-shortcut" aria-hidden="true">
          {shortcut}
        </kbd>
      </label>
      <div className="record-filters" role="group" aria-label="Filter records">
        <button
          type="button"
          aria-pressed={!favoritesOnly}
          disabled={busy || shortcutsBlocked}
          onClick={() => changeFilter(false)}
        >
          All
        </button>
        <button
          ref={favoritesButton}
          type="button"
          aria-pressed={favoritesOnly}
          disabled={busy || shortcutsBlocked}
          onClick={() => changeFilter(true)}
        >
          Favorites
        </button>
      </div>
      {tagOptions.length > 0 && (
        <div className="record-tag-filter">
          <label>
            Tag
            <select
              ref={tagFilter}
              aria-label="Filter by tag"
              value={activeTag}
              disabled={busy}
              onChange={(event) => changeTag(event.target.value)}
            >
              <option value="">All tags</option>
              {tagOptions.map((tag) => (
                <option key={tag} value={tag}>
                  {tag}
                </option>
              ))}
            </select>
          </label>
          {activeTag && (
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                changeTag("");
                tagFilter.current?.focus();
              }}
            >
              Clear tag
            </button>
          )}
        </div>
      )}
      <p className="muted records-count">
        {ready
          ? `${rows.length} ${rows.length === 1 ? "record" : "records"}`
          : "Searching…"}
      </p>
      <p className="records-keyboard-hint" aria-hidden="true">
        ↑ ↓ Navigate · Enter Open
      </p>
      <div aria-label="Records" ref={list} onKeyDown={navigate}>
        {ready &&
          rows.map((row) => (
            <button
              type="button"
              key={row.id}
              disabled={busy}
              className={"record-row " + (selected === row.id ? "active" : "")}
              aria-current={selected === row.id ? "true" : undefined}
              onClick={(event) => open(row, event.detail === 0)}
            >
              <span className="avatar">
                {row.title.slice(0, 1).toUpperCase()}
              </span>
              <span>
                <strong>{row.title}</strong>
                <small>{row.login}</small>
              </span>
              {row.favorite && (
                <span
                  className="record-favorite-indicator"
                  role="img"
                  aria-label="Favorite"
                >
                  ★
                </span>
              )}
            </button>
          ))}
        {ready && !rows.length && (
          <p className="empty">
            {query || activeTag
              ? "No matching records."
              : favoritesOnly
                ? "No favorites yet. Open a record and select the star to add it."
                : isReadOnly
                  ? "Your vault is empty."
                  : "Your vault is empty. Add your first record."}
          </p>
        )}
      </div>
    </>
  );
}
