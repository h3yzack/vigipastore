export default function LocalDateTime({
  value,
  dateOnly = false,
}: {
  value: number;
  dateOnly?: boolean;
}) {
  const date = new Date(value);
  return (
    <time dateTime={date.toISOString()}>
      {new Intl.DateTimeFormat(undefined, {
        dateStyle: "medium",
        timeStyle: dateOnly ? undefined : "long",
      }).format(date)}
    </time>
  );
}
