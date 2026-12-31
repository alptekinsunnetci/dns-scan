import { type FormEvent, useState } from "react";
import { api } from "../api";
import { formatDuration, useLang } from "../i18n";
import type { Bootstrap, Comparison, ScanJob } from "../types";
import { Check, Empty, ErrorNote, message } from "../ui";
import { ComparisonTable, Records } from "./Result";

export function LookupView({ boot }: { boot: Bootstrap }) {
  const { t, lang } = useLang();
  const [name, setName] = useState("");
  const [types, setTypes] = useState<string[]>([]); // empty: default types
  const [compare, setCompare] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [job, setJob] = useState<ScanJob>();
  const [comparison, setComparison] = useState<Comparison[]>();
  const toggle = (x: string) => setTypes((v) => (v.includes(x) ? v.filter((y) => y !== x) : [...v, x]));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim() || busy) return;
    setBusy(true);
    setError("");
    try {
      if (compare) {
        const list = types.length ? types : ["A", "AAAA", "MX", "NS", "TXT"];
        setComparison(await Promise.all(list.map((x) => api.compare(name, x))));
        setJob(undefined);
      } else {
        setJob(await api.lookup(name, types));
        setComparison(undefined);
      }
    } catch (err) {
      setError(message(err));
    }
    setBusy(false);
  };

  return (
    <>
      <h1>{t("lookup.title")}</h1>
      <form onSubmit={submit}>
        <div className="omnibox">
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder={t("scan.placeholder")} aria-label={t("scan.domain")} autoFocus spellCheck={false} autoCapitalize="none" autoComplete="off" />
          <button className="primary" disabled={!name.trim() || busy}>{t("lookup.go")}</button>
        </div>
        <div className="filters" role="group" aria-label={t("lookup.types")}>
          <button type="button" className="chip" aria-pressed={types.length === 0} onClick={() => setTypes([])}>{t("lookup.default")}</button>
          <span className="gap" />
          {boot.types.map((x) => <button type="button" key={x} className="chip mono" aria-pressed={types.includes(x)} onClick={() => toggle(x)}>{x}</button>)}
        </div>
        <Check checked={compare} onChange={setCompare} label={t("lookup.compare")} hint={t("lookup.compare.d")} />
      </form>
      <ErrorNote error={error} onClose={() => setError("")} />
      <div className="lookupresult" aria-busy={busy}>
        {comparison && <ComparisonTable items={comparison} />}
        {job && (
          <>
            {job.errors.map((e, i) => <p key={i} className="note"><span className="mono">{e.target}: {e.message}</span></p>)}
            {job.records && <Records sets={job.records} />}
            <p className="muted small">{formatDuration(new Date(job.finished_at).getTime() - new Date(job.started_at).getTime(), lang)} · {[...new Set(job.records?.map((r) => r.resolver).filter(Boolean))].join(", ")}</p>
          </>
        )}
        {!job && !comparison && <Empty>{t("lookup.empty")}</Empty>}
      </div>
    </>
  );
}
