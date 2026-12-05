import { useEffect, useRef } from "react";
export default function DeleteDialog({
  title,
  busy,
  cancel,
  confirm,
}: {
  title: string;
  busy: boolean;
  cancel: () => void;
  confirm: () => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    ref.current?.showModal();
    return () => previous?.focus();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-labelledby="delete-title"
      onCancel={(e) => {
        e.preventDefault();
        cancel();
      }}
    >
      <h2 id="delete-title">Delete this record?</h2>
      <p>This removes “{title}” from this vault. Backups are unchanged.</p>
      <div className="actions">
        <button autoFocus onClick={cancel}>
          Cancel
        </button>
        <button className="danger" disabled={busy} onClick={confirm}>
          Confirm delete
        </button>
      </div>
    </dialog>
  );
}
