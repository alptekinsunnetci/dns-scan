import { useEffect, useState } from "react";
import { api, on } from "../api";
import { formatDate, type Key, useLang } from "../i18n";
import type { ScanSummary } from "../types";
import { Empty, ErrorNote, message, SevCounts } from "../ui";

export function HistoryView({ onOpen }: { onOpen: (id: string) => void }) {
  const { t, lang } = useLang();
  const [scans, setScans] = useState<ScanSummary[]>();
  const [filter, setFilter] = useState("");
  const [asking, setAsking] = useState("");
  const [error, setError] = useState("");
  const load = () => api.listScans().then(setScans, (e) => setError(message(e)));
  useEffect(() => { void load(); const a = on("scan:done", load), b = on("monitor:run", load); return () => { a(); b(); }; }, []);
  const q = filter.trim().toLowerCase();
  const shown = scans?.filter((s) => s.domain.includes(q)) ?? [];
  const remove = (id: string) => api.deleteScan(id).then(load, (e) => setError(message(e))).finally(() => setAsking(""));

  return (
    <>
      <h1>{t("history.title")}</h1>
      <ErrorNote error={error} onClose={() => setError("")} />
      {scans && scans.length === 0 && <Empty>{t("history.empty")}</Empty>}
      {scans && scans.length > 0 && (
        <>
          <div className="filters"><input type="search" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder={t("history.filter")} aria-label={t("history.filter")} /></div>
          {shown.length === 0 ? <Empty>{t("history.nomatch")}</Empty> : (
            <div className="tablewrap"><table>
              <thead><tr><th>{t("scan.domain")}</th><th>{t("history.date")}</th><th>{t("history.findings")}</th><th className="right">{t("result.hosts")}</th><th className="right">{t("result.records")}</th><th /></tr></thead>
              <tbody>
                {shown.map((s) => (
                  <tr key={s.id}>
                    <td><button className="link mono" onClick={() => onOpen(s.id)}>{s.domain}</button>{s.kind === "monitor" && <small className="muted">{t("history.monitor")}</small>}</td>
                    <td className="nowrap">{formatDate(s.started_at, lang)}</td>
                    <td>{s.status === "completed" ? <SevCounts counts={s.findings} /> : <span className="warn">{t(`status.${s.status}` as Key)}</span>}</td>
                    <td className="right num">{s.assets || ""}</td>
                    <td className="right num">{s.records || ""}</td>
                    <td className="right nowrap">
                      {asking === s.id
                        ? <span className="confirm">{t("history.deleteq")} <button className="danger" autoFocus onClick={() => remove(s.id)}>{t("history.yes")}</button> <button className="quiet" onClick={() => setAsking("")}>{t("history.no")}</button></span>
                        : <button className="quiet" onClick={() => setAsking(s.id)}>{t("history.delete")}</button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table></div>
          )}
        </>
      )}
    </>
  );
}
