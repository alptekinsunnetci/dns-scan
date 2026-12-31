import { type ReactNode, useEffect, useId, useRef, useState } from "react";
import { type Key, useLang } from "./i18n";
import { severities, type Severity } from "./types";

const paths: Record<string, string> = {
  scan: "M10.5 4a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13Zm4.8 11.3L20 20",
  lookup: "M4 6h16M4 12h10M4 18h7",
  history: "M4 12a8 8 0 1 0 2.6-5.9M4 4v4h4M12 8v4.5l3 1.8",
  monitor: "M3 12h4l2.5-6 4 12 2.5-6h5",
  resolvers: "M4 5h16v5H4zM4 14h16v5H4zM7.5 7.5h.01M7.5 16.5h.01",
  settings: "M5 7h8M17 7h2M5 17h2M11 17h8M15 5v4M9 15v4",
  close: "M6 6l12 12M18 6 6 18",
  check: "m5 12.5 4.5 4.5L19 7.5",
  down: "m7 10 5 5 5-5",
  copy: "M9 9h10v10H9zM5 15V5h10",
  warn: "M12 4 3 19.5h18L12 4Zm0 6v4.5M12 17h.01",
};

export function Icon({ name, size = 18 }: { name: keyof typeof paths & string; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={paths[name]} />
    </svg>
  );
}

export function Check({ checked, onChange, label, hint, disabled }: { checked: boolean; onChange: (v: boolean) => void; label: ReactNode; hint?: ReactNode; disabled?: boolean }) {
  return (
    <label className={"check" + (disabled ? " disabled" : "")}>
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span>
        {label}
        {hint && <small>{hint}</small>}
      </span>
    </label>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: (id: string) => ReactNode }) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <div>
        {children(id)}
        {hint && <small>{hint}</small>}
      </div>
    </div>
  );
}

// Host allows a line break after each dot or colon, so that long names and IPv6
// addresses wrap between labels.
export function Host({ name }: { name: string }) {
  const parts = /^[\d.]+$/.test(name) ? [name] : name.match(/[^.:]+[.:]*|[.:]+/g) ?? [];
  return <>{parts.map((l, i) => <span key={i}>{i > 0 && <wbr />}{l}</span>)}</>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="empty">{children}</p>;
}

export function ErrorNote({ error, onClose }: { error: string; onClose?: () => void }) {
  const { t } = useLang();
  if (!error) return null;
  return (
    <div className="note bad" role="alert">
      <Icon name="warn" />
      <span>{error}</span>
      {onClose && <button className="icon" onClick={onClose} aria-label={t("dismiss")}><Icon name="close" size={16} /></button>}
    </div>
  );
}

export function Sev({ s }: { s: Severity }) {
  const { t } = useLang();
  return <span className={"sev " + s.toLowerCase()}>{t(("sev." + s) as Key)}</span>;
}

// SevCounts shows the counts of findings that need action; info is left out.
export function SevCounts({ counts }: { counts: Partial<Record<Severity, number>> }) {
  const { t } = useLang();
  const shown = severities.filter((s) => s !== "INFO" && (counts[s] ?? 0) > 0);
  return (
    <span className="sevcounts">
      {shown.map((s) => <span key={s} className={"sev " + s.toLowerCase()}>{counts[s]} {t(("sev." + s) as Key).toLocaleLowerCase()}</span>)}
    </span>
  );
}

// DomainName sets the labels of a name apart, because the hierarchy of labels
// is what this application is about.
export function DomainName({ name }: { name: string }) {
  const labels = name.split(".");
  return <>{labels.map((l, i) => <span key={i}>{l}{i < labels.length - 1 && <><span className="dot">.</span><wbr /></>}</span>)}</>;
}

export function Copy({ text }: { text: string }) {
  const { t } = useLang();
  const [done, setDone] = useState(false);
  useEffect(() => {
    if (!done) return;
    const id = setTimeout(() => setDone(false), 1200);
    return () => clearTimeout(id);
  }, [done]);
  return (
    <button className="icon copy" aria-label={done ? t("copied") : t("copy")} title={done ? t("copied") : t("copy")}
      onClick={() => navigator.clipboard.writeText(text).then(() => setDone(true), () => {})}>
      <Icon name={done ? "check" : "copy"} size={15} />
    </button>
  );
}

export function Menu({ label, items }: { label: string; items: { label: string; run: () => void }[] }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    ref.current?.querySelector<HTMLButtonElement>("[role=menuitem]")?.focus();
    const away = (e: MouseEvent) => !ref.current?.contains(e.target as Node) && setOpen(false);
    document.addEventListener("mousedown", away);
    return () => document.removeEventListener("mousedown", away);
  }, [open]);
  const keys = (e: React.KeyboardEvent) => {
    if (!open) return;
    const all = [...(ref.current?.querySelectorAll<HTMLButtonElement>("[role=menuitem]") ?? [])];
    const i = all.indexOf(document.activeElement as HTMLButtonElement);
    if (e.key === "ArrowDown") all[(i + 1) % all.length].focus();
    else if (e.key === "ArrowUp") all[(i - 1 + all.length) % all.length].focus();
    else if (e.key === "Escape") { setOpen(false); ref.current?.querySelector("button")?.focus(); }
    else return;
    e.preventDefault();
  };
  return (
    <div className="menu" ref={ref} onKeyDown={keys}>
      <button aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen(!open)}>{label}<Icon name="down" size={16} /></button>
      {open && (
        <div role="menu">
          {items.map((it) => <button key={it.label} role="menuitem" onClick={() => { setOpen(false); it.run(); }}>{it.label}</button>)}
        </div>
      )}
    </div>
  );
}

export function Tabs<K extends string>({ tabs, value, onChange }: { tabs: { key: K; label: string; count?: number }[]; value: K; onChange: (k: K) => void }) {
  const move = (e: React.KeyboardEvent) => {
    const d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    if (!d) return;
    const i = tabs.findIndex((x) => x.key === value);
    onChange(tabs[(i + d + tabs.length) % tabs.length].key);
    const list = e.currentTarget;
    requestAnimationFrame(() => list.querySelector<HTMLButtonElement>("[aria-selected=true]")?.focus());
  };
  return (
    <div className="tabs" role="tablist" onKeyDown={move}>
      {tabs.map((x) => (
        <button key={x.key} role="tab" aria-selected={x.key === value} tabIndex={x.key === value ? 0 : -1} onClick={() => onChange(x.key)}>
          {x.label}{x.count !== undefined && <span className="count">{x.count}</span>}
        </button>
      ))}
    </div>
  );
}

export const message = (e: unknown) => (e instanceof Error ? e.message : String(e));
