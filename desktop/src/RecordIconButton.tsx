import type { ButtonHTMLAttributes } from "react";

const paths = {
  edit: "m14.5 5.5 4 4M4 20l4.2-.9L20 7.3a1.8 1.8 0 0 0 0-2.6l-.7-.7a1.8 1.8 0 0 0-2.6 0L4.9 15.8 4 20Z",
  delete: "M4 7h16M9 7V4h6v3m3 0-1 13H7L6 7m4 4v5m4-5v5",
  copy: "M16 4H6a2 2 0 0 0-2 2v10M10 8h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-8a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2Z",
  reveal:
    "M2 12s3.2-6 10-6 10 6 10 6-3.2 6-10 6-10-6-10-6ZM14.5 12a2.5 2.5 0 1 0-5 0 2.5 2.5 0 0 0 5 0Z",
  hide: "m3 3 18 18m-4.1-4.1c-1.4.8-3 1.1-4.9 1.1-6.8 0-10-6-10-6a15.5 15.5 0 0 1 4.2-4.3m3.3-1.4A12.8 12.8 0 0 1 12 6c6.8 0 10 6 10 6a15.5 15.5 0 0 1-2.6 3.1",
} as const;

export default function RecordIconButton({
  icon,
  label,
  tooltip = label,
  className,
  ...button
}: Pick<
  ButtonHTMLAttributes<HTMLButtonElement>,
  "disabled" | "onClick" | "aria-pressed" | "className"
> & {
  icon: keyof typeof paths | "favorite" | "unfavorite";
  label: string;
  tooltip?: string;
}) {
  return (
    <button
      {...button}
      type="button"
      className={
        className ? `record-icon-button ${className}` : "record-icon-button"
      }
      aria-label={label}
      title={tooltip}
    >
      {icon === "favorite" || icon === "unfavorite" ? (
        <span aria-hidden="true">{icon === "favorite" ? "★" : "☆"}</span>
      ) : (
        <svg
          aria-hidden="true"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth={1.8}
          strokeLinecap="round"
          strokeLinejoin="round"
        >
          <path d={paths[icon]} />
        </svg>
      )}
    </button>
  );
}
