import { useEffect, useState } from "react";
import type { Operation, Summary } from "./types";

export type HealthRecord = Pick<Summary, "id" | "title">;
export type HealthActions = {
  busy: boolean;
  run: (op: Operation) => Promise<unknown>;
  open: (record: HealthRecord) => void;
  onLocked: (error: "Locked") => void;
};

type Report<T> =
  { state: "loading" } | { state: "error" } | { state: "ready"; rows: T };

export function usePasswordHealthReport<T>(
  kind: "password_reuse" | "password_age" | "weak_passwords",
  { run, onLocked }: HealthActions,
) {
  const [report, setReport] = useState<Report<T>>({ state: "loading" });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let current = true;
    void run({ kind })
      .then((rows) => {
        if (current) setReport({ state: "ready", rows: rows as T });
      })
      .catch((error) => {
        if (!current) return;
        if (error === "Locked") onLocked(error);
        else setReport({ state: "error" });
      });
    return () => {
      current = false;
    };
  }, [attempt, kind, onLocked, run]);

  const retry = () => {
    setReport({ state: "loading" });
    setAttempt((value) => value + 1);
  };
  return { report, retry };
}
