import { useEffect, useState } from "react";

export type AccentId =
  | "blue"
  | "sky"
  | "indigo"
  | "violet"
  | "purple"
  | "pink"
  | "rose"
  | "red"
  | "orange"
  | "amber"
  | "emerald"
  | "teal";

export interface AccentOption {
  id: AccentId;
  label: string;
  swatch: string;
}

export const ACCENT_COLORS: AccentOption[] = [
  { id: "blue", label: "Blue", swatch: "#3b82f6" },
  { id: "sky", label: "Sky", swatch: "#0ea5e9" },
  { id: "indigo", label: "Indigo", swatch: "#6366f1" },
  { id: "violet", label: "Violet", swatch: "#8b5cf6" },
  { id: "purple", label: "Purple", swatch: "#a855f7" },
  { id: "pink", label: "Pink", swatch: "#ec4899" },
  { id: "rose", label: "Rose", swatch: "#f43f5e" },
  { id: "red", label: "Red", swatch: "#ef4444" },
  { id: "orange", label: "Orange", swatch: "#f97316" },
  { id: "amber", label: "Amber", swatch: "#f59e0b" },
  { id: "emerald", label: "Emerald", swatch: "#10b981" },
  { id: "teal", label: "Teal", swatch: "#14b8a6" },
];

export const DEFAULT_ACCENT: AccentId = "blue";
const STORAGE_KEY = "relayarr-accent";
const CHANGE_EVENT = "relayarr:accent-change";
const VALID = new Set<string>(ACCENT_COLORS.map((c) => c.id));

export function getAccent(): AccentId {
  try {
    const raw = localStorage.getItem(STORAGE_KEY) || "";
    if (VALID.has(raw)) return raw as AccentId;
  } catch {
    /* ignore storage errors */
  }
  return DEFAULT_ACCENT;
}

export function applyAccent(id: AccentId): void {
  const next: AccentId = VALID.has(id) ? id : DEFAULT_ACCENT;
  document.documentElement.dataset.accent = next;
  try {
    localStorage.setItem(STORAGE_KEY, next);
  } catch {
    /* ignore storage errors */
  }
  window.dispatchEvent(new CustomEvent(CHANGE_EVENT, { detail: next }));
}

export function initAccent(): void {
  document.documentElement.dataset.accent = getAccent();
}

export function useAccent(): [AccentId, (id: AccentId) => void] {
  const [accent, setAccentState] = useState<AccentId>(getAccent);

  useEffect(() => {
    const onCustom = (e: Event) => {
      const next = (e as CustomEvent<AccentId>).detail;
      if (next && VALID.has(next)) setAccentState(next);
    };
    const onStorage = (e: StorageEvent) => {
      if (e.key === STORAGE_KEY) {
        const next = getAccent();
        document.documentElement.dataset.accent = next;
        setAccentState(next);
      }
    };
    window.addEventListener(CHANGE_EVENT, onCustom);
    window.addEventListener("storage", onStorage);
    return () => {
      window.removeEventListener(CHANGE_EVENT, onCustom);
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  return [accent, applyAccent];
}
