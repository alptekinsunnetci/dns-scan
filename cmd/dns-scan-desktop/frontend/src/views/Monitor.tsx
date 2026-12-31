import { type FormEvent, useCallback, useEffect, useState } from "react";
import { api, on } from "../api";
import { formatDate, type Key, useLang } from "../i18n";
import type { Change, Config, Monitor } from "../types";
import { Check, Empty, ErrorNote, Field, message } from "../ui";
import { isAuthorized } from "./Scan";

const intervals = [15, 60, 360, 1440, 10080];

export function MonitorView({ config, onOpen }: { config: Config; onOpen: (id: string) => void }) {
  const { t, lang } = useLang();
  const [monitors, setMonitors] = useState<Monitor[]>();
  const [changes, setChanges] = useState<Change[]>([]);
  const [busy, setBusy] = useState<string[]>([]);
  const [adding, setAdding] = useState(false);
  const [error, setError] = useState("");
  const load = useCallback(() => {
    api.listMonitors().then(setMonitors, (e) => setError(message(e)));
    api.listChanges().then(setChanges, () => {});
  }, []);
  useEffect(() => { load(); return on("monitor:run", (r) => { setBusy((b) => b.filter((d) => d !== r.domain)); load(); }); }, [load]);
  const act = (p: Promise<unknown>) => p.then(load, (e) => setError(message(e)));
  const every = (m: Monitor) => {
    const min = Math.round(m.interval_ms / 60_000);
    return intervals.includes(min) ? t(`mon.i.${min}` as Key) : min % 60 === 0 ? `${min / 60} h` : `${min} min`;
  };

  return (
    <>
      <div className="sectionhead"><h1>{t("mon.title")}</h1>{!adding && <button className="primary" onClick={() => setAdding(true)}>{t("mon.add")}</button>}</div>
      <p className="lead">{t("mon.lead")}</p>
      <ErrorNote error={error} onClose={() => setError("")} />
      {adding && <AddForm config={config} onClose={() => setAdding(false)} onAdded={(d) => { setBusy((b) => [...b, d]); setAdding(false); load(); }} />}
      {monitors?.length === 0 && !adding && <Empty>{t("mon.empty")}</Empty>}
      {monitors && monitors.length > 0 && (
        <div className="tablewrap"><table>
          <thead><tr><th>{t("scan.domain")}</th><th>{t("mon.last")}</th><th>{t("mon.next")}</th><th /></tr></thead>
          <tbody>
            {monitors.map((m) => (
              <tr key={m.domain}>
                <td><span className="mono">{m.domain}</span><small className="muted">{t("mon.interval", { v: every(m) })}{m.discovery && ` · ${t("scan.discovery")}`}{m.webhook && ` · ${m.webhook}`}</small></td>
                <td>{busy.includes(m.domain) ? t("mon.running") : m.last_run ? formatDate(m.last_run, lang) : t("mon.never")}{m.last_error && <small className="warn">{m.last_error}</small>}</td>
                <td>{formatDate(m.next_run, lang)}</td>
                <td className="right nowrap">
                  <button className="quiet" disabled={busy.includes(m.domain)} onClick={() => { setBusy((b) => [...b, m.domain]); act(api.runMonitor(m.domain)); }}>{t("mon.run")}</button>
                  <button className="quiet" onClick={() => act(api.deleteMonitor(m.domain))}>{t("mon.remove")}</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table></div>
      )}
      {(changes.length > 0 || (monitors?.length ?? 0) > 0) && (
        <section>
          <h2>{t("mon.changes")}</h2>
          {changes.length === 0 ? <Empty>{t("mon.nochanges")}</Empty> : (
            <ul className="changes">
              {changes.map((c, i) => (
                <li key={i} className={c.action}>
                  <button className="link muted" onClick={() => onOpen(c.scan_id)}>{formatDate(c.detected_at, lang)}</button>
                  <span className="verb">{t(`mon.${c.action}`)}</span>
                  <span className="tag mono">{c.type === "HOST" ? t("mon.HOST") : c.type}</span>
                  <span className="mono value">{c.name}{c.value && <span className="muted"> {c.value}</span>}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
    </>
  );
}

function AddForm({ config, onClose, onAdded }: { config: Config; onClose: () => void; onAdded: (domain: string) => void }) {
  const { t } = useLang();
  const [domain, setDomain] = useState("");
  const [minutes, setMinutes] = useState(360);
  const [discovery, setDiscovery] = useState(false);
  const [webhook, setWebhook] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const ok = !discovery || authorized || isAuthorized(config, domain);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api.addMonitor({ domain, minutes, discovery, webhook: webhook.trim(), authorized });
      onAdded(domain.trim().toLowerCase());
    } catch (err) {
      setError(message(err));
      setBusy(false);
    }
  };
  return (
    <form className="panel" onSubmit={submit}>
      <Field label={t("scan.domain")}>{(id) => <input id={id} className="mono" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder={t("scan.placeholder")} autoFocus spellCheck={false} />}</Field>
      <Field label={t("mon.every")}>{(id) => <select id={id} value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>{intervals.map((n) => <option key={n} value={n}>{t(`mon.i.${n}` as Key)}</option>)}</select>}</Field>
      <Field label={t("mon.webhook")} hint={t("mon.webhook.d")}>{(id) => <input id={id} value={webhook} onChange={(e) => setWebhook(e.target.value)} placeholder={t("mon.webhook.ph")} spellCheck={false} />}</Field>
      <Check checked={discovery} onChange={setDiscovery} label={t("mon.hosts")} />
      {discovery && !isAuthorized(config, domain) && <Check checked={authorized} onChange={setAuthorized} label={t("scan.authorize")} hint={t("scan.authorize.d")} />}
      <ErrorNote error={error} onClose={() => setError("")} />
      <div className="actions"><button className="primary" disabled={!domain.trim() || !ok || busy}>{t("mon.add")}</button><button type="button" className="quiet" onClick={onClose}>{t("mon.cancel")}</button></div>
    </form>
  );
}
