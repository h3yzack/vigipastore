import { useEffect, useId, useRef, useState, type KeyboardEvent } from "react";

export function addTags(tags: string[], additions: string[]) {
  const next = [...tags];
  for (const tag of additions) {
    if (tag && !next.includes(tag)) next.push(tag);
  }
  return next;
}

export default function TagInput({
  tags,
  draft,
  options,
  changeTags,
  changeDraft,
  disabled,
}: {
  tags: string[];
  draft: string;
  options: string[];
  changeTags: (tags: string[]) => void;
  changeDraft: (value: string) => void;
  disabled: boolean;
}) {
  const input = useRef<HTMLInputElement>(null);
  const id = useId();
  const [expanded, setExpanded] = useState(false);
  const [highlight, setHighlight] = useState(0);
  const entry = draft.trim();
  const prefix = entry.toLowerCase();
  const suggestions = entry
    ? options
        .filter(
          (tag) => !tags.includes(tag) && tag.toLowerCase().startsWith(prefix),
        )
        .slice(0, 7)
    : [];
  const choices = suggestions.map((tag) => ({ tag, label: tag, isNew: false }));
  if (entry && !tags.includes(entry) && !suggestions.includes(entry))
    choices.push({ tag: entry, label: `Add “${entry}”`, isNew: true });
  const visible = expanded && !disabled && choices.length > 0;
  const active = Math.min(highlight, choices.length - 1);
  const optionId = (index: number) => `${id}-option-${index}`;
  const listId = `${id}-suggestions`;
  useEffect(() => {
    if (visible)
      document
        .getElementById(`${id}-option-${active}`)
        ?.scrollIntoView?.({ block: "nearest" });
  }, [active, id, visible]);

  const select = (tag: string) => {
    changeTags(addTags(tags, [tag]));
    changeDraft("");
    setExpanded(false);
    setHighlight(0);
  };
  const handleKey = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.nativeEvent.isComposing || event.keyCode === 229) return;
    if (event.key === "Escape" && visible) {
      event.preventDefault();
      setExpanded(false);
    } else if (event.key === "Enter" && entry) {
      event.preventDefault();
      select(visible ? choices[active].tag : entry);
    } else if (
      (event.key === "ArrowDown" || event.key === "ArrowUp") &&
      choices.length
    ) {
      event.preventDefault();
      setExpanded(true);
      setHighlight(
        !visible
          ? event.key === "ArrowDown"
            ? 0
            : choices.length - 1
          : Math.max(
              0,
              Math.min(
                choices.length - 1,
                active + (event.key === "ArrowDown" ? 1 : -1),
              ),
            ),
      );
    }
  };

  return (
    <div className="tag-editor">
      <label htmlFor={id}>Tags</label>
      <div className="tag-entry">
        {tags.map((tag, index) => (
          <button
            key={index}
            type="button"
            className="tag-chip"
            aria-label={`Remove tag ${tag}`}
            disabled={disabled}
            onClick={() => {
              changeTags(tags.filter((_, i) => i !== index));
              input.current?.focus();
            }}
          >
            <span>{tag}</span>
            <span aria-hidden="true">×</span>
          </button>
        ))}
        <input
          ref={input}
          id={id}
          role="combobox"
          aria-autocomplete="list"
          aria-expanded={visible}
          aria-controls={visible ? listId : undefined}
          aria-activedescendant={visible ? optionId(active) : undefined}
          autoComplete="off"
          placeholder="Add a tag"
          maxLength={8192}
          disabled={disabled}
          value={draft}
          onFocus={() => setExpanded(true)}
          onBlur={() => setExpanded(false)}
          onKeyDown={handleKey}
          onChange={(event) => {
            const value = event.target.value;
            if ((event.nativeEvent as InputEvent).isComposing) {
              changeDraft(value);
              return;
            }
            const parts = value.split(",");
            const remainder = parts.pop() ?? "";
            if (parts.length)
              changeTags(
                addTags(
                  tags,
                  parts.map((part) => part.trim()),
                ),
              );
            changeDraft(remainder);
            setHighlight(0);
            setExpanded(true);
          }}
        />
      </div>
      {visible && (
        <ul
          id={listId}
          role="listbox"
          aria-label="Tag suggestions"
          className="tag-suggestions"
        >
          {choices.map(({ tag, label, isNew }, index) => (
            <li
              id={optionId(index)}
              key={tag}
              role="option"
              className={isNew ? "tag-suggestion-new" : undefined}
              aria-selected={index === active}
              onMouseDown={(event) => event.preventDefault()}
              onClick={() => select(tag)}
            >
              {label}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
