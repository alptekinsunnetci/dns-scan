import { type FormEvent, useEffect, useState } from "react";
import type { Running } from "../App";
import { api, type ScanRequest } from "../api";
import { formatDate, type Key, useLang } from "../i18n";
import type { Config, ScanOptions, ScanSummary } from "../types";
import { Check, DomainName, Icon, message, SevCounts, ErrorNote } from "../ui";

const modules = ["records", "discovery", "audit", "intelligence"] as const;
const defaults: ScanOptions = { records: true, discovery: true, audit: true, intelligence: true, rdap: true };

export function bare(input: string): string {
  return input.trim().toLowerCase().replace(/^[a-z]+:\/\//, "").replace(/[/:?#].*$/, "").replace(/\.$/, "");
}

export function isAuthorized(config: Config, domain: string): boolean {
  const d = bare(domain);
  return d !== "" && config.scope.authorized_domains.some((a) => d === a || d.endsWith("." + a));
}

export function ScanForm({ config, prefill, onStart, onOpen, onHistory }: {
  config: Config; prefill?: ScanRequest; onStart: (r: ScanRequest) => Promise<void>; onOpen: (id: string) => void; onHistory: () => void;
}) {
  const { t, lang } = useLang();
  const [domain, setDomain] = useState(prefill?.domain ?? "");
  const [o, setO] = useState<ScanOptions>({ ...defaults, ...prefill?.options });
  const [selectors, setSelectors] = useState(prefill?.options.dkim_selectors?.join(", ") ?? "");
  const [authorized, setAuthorized] = useState(false);
  const [remember, setRemember] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [recent, setRecent] = useState<ScanSummary[]>([]);
  const set = (p: Partial<ScanOptions>) => setO((v) => ({ ...v, ...p }));

  useEffect(() => { api.listScans().then((s) => setRecent(s.filter((x) => x.kind !== "monitor").slice(0, 5)), () => {}); }, []);

  const active = o.discovery || o.audit;
  const known = isAuthorized(config, domain);
  const nothing = !modules.some((m) => o[m]);
  const ready = domain.trim() !== "" && !nothing && (!active || known || authorized);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ready || busy) return;
    setBusy(true);
    await onStart({
      domain, authorized: authorized || known, remember: remember && authorized && !known,
      options: { ...o, types: undefined, dkim_selectors: selectors.split(/[\s,]+/).filter(Boolean) },
    });
    setBusy(false);
  };

  return (
    <>
      <h1>{t("scan.title")}</h1>
      <form onSubmit={submit}>
        <div className="omnibox">
          <input value={domain} onChange={(e) => { setDomain(e.target.value); setAuthorized(false); }} placeholder={t("scan.placeholder")} aria-label={t("scan.domain")}
            autoFocus spellCheck={false} autoCapitalize="none" autoComplete="off" />
          <button className="primary" disabled={!ready || busy}>{t("scan.start")}</button>
        </div>

        {active && (
          <div className="authorize">
            {known ? <p className="ok"><Icon name="check" />{t("scan.authorized", { domain: bare(domain) })}</p> : (
              <>
                <Check checked={authorized} onChange={setAuthorized} label={t("scan.authorize")} hint={t("scan.authorize.d")} />
                {authorized && <Check checked={remember} onChange={setRemember} label={t("scan.remember")} />}
              </>
            )}
          </div>
        )}

        <fieldset className="modules">
          <legend>{t("scan.what")}</legend>
          {modules.map((m) => <Check key={m} checked={o[m]} onChange={(v) => set({ [m]: v })} label={t(`scan.${m}`)} hint={t(`scan.${m}.d`)} />)}
        </fieldset>
        {nothing && <p className="hint">{t("scan.nothing")}</p>}

        <details className="options">
          <summary>{t("scan.options")}</summary>
          <div className="optiongrid">
            <div>
              <h3>{t("scan.discovery")}</h3>
              <Check disabled={!o.discovery} checked={!!o.passive} onChange={(v) => set({ passive: v })} label={t("scan.passive")} hint={t("scan.passive.d")} />
              <label className="stack">{t("scan.depth")}
                <select disabled={!o.discovery} value={o.recursive_depth ?? 0} onChange={(e) => set({ recursive_depth: Number(e.target.value) })}>
                  <option value={0}>{t("scan.depth.0")}</option>
                  {[1, 2, 3].map((n) => <option key={n} value={n}>{t(n === 1 ? "scan.depth.1" : "scan.depth.n", { n })}</option>)}
                </select>
                {!!o.recursive_depth && <small>{t("scan.depth.d")}</small>}
              </label>
              <div className="stack">{t("scan.wordlist")}
                <div className="row">
                  <span className="path">{o.wordlist || config.discovery.wordlist || t("scan.wordlist.default")}</span>
                  <button type="button" disabled={!o.discovery} onClick={() => api.pickWordlist(t("scan.wordlist")).then((p) => p && set({ wordlist: p }), (e) => setError(message(e)))}>{t("scan.wordlist.pick")}</button>
                  {o.wordlist && <button type="button" className="quiet" onClick={() => set({ wordlist: "" })}>{t("scan.wordlist.reset")}</button>}
                </div>
              </div>
            </div>
            <div>
              <h3>{t("scan.audit")}</h3>
              <Check disabled={!o.audit} checked={!!o.axfr} onChange={(v) => set({ axfr: v })} label={t("scan.axfr")} hint={t("scan.axfr.d")} />
              <label className="stack">{t("scan.selectors")}
                <input disabled={!o.audit} value={selectors} onChange={(e) => setSelectors(e.target.value)} placeholder={t("scan.selectors.ph")} spellCheck={false} />
              </label>
              <h3>{t("scan.intelligence")}</h3>
              <Check disabled={!o.intelligence} checked={!!o.rdap} onChange={(v) => set({ rdap: v })} label={t("scan.rdap")} hint={t("scan.rdap.d")} />
            </div>
          </div>
        </details>
        <ErrorNote error={error} onClose={() => setError("")} />
      </form>

      {recent.length > 0 && (
        <section>
          <div className="sectionhead"><h2>{t("scan.recent")}</h2><button className="quiet" onClick={onHistory}>{t("scan.all")}</button></div>
          <ul className="rows">
            {recent.map((s) => (
              <li key={s.id}><button onClick={() => onOpen(s.id)}>
                <span className="mono grow">{s.domain}</span>
                {s.status !== "completed" ? <span className="muted">{t(`status.${s.status}` as Key)}</span> : <SevCounts counts={s.findings} />}
                <time className="muted">{formatDate(s.started_at, lang)}</time>
              </button></li>
            ))}
          </ul>
        </section>
      )}
    </>
  );
}

export function RunningView({ run, onStop }: { run: Running; onStop: () => void }) {
  const { t } = useLang();
  const wanted = modules.filter((m) => run.request.options[m]);
  return (
    <>
      <header className="resulthead">
        <div><h1 className="domain"><DomainName name={bare(run.request.domain)} /></h1></div>
        <button onClick={onStop} disabled={run.stopping}>{run.stopping ? t("scan.stopping") : t("scan.cancel")}</button>
      </header>
      <ol className="stages" aria-live="off">
        {wanted.map((m) => {
          const s = run.stages.find((x) => x.stage === m);
          const share = !s ? 0 : s.state === "done" ? 1 : s.total > 0 ? s.done / s.total : 0;
          return (
            <li key={m} className={s?.state ?? "waiting"}>
              <span className="name">{t(`scan.${m}`)}</span>
              <span className="bar"><i style={{ transform: `scaleX(${share})` }} /></span>
              <span className="muted num">{!s ? t("scan.waiting") : s.state === "done" ? t("scan.done") : s.total > 0 ? `${s.done} / ${s.total}` : t("scan.running")}</span>
            </li>
          );
        })}
      </ol>
      {run.assets.length > 0 && (
        <section>
          <h2>{t("scan.foundsofar")} <span className="count">{run.assets.length}</span></h2>
          <div className="tablewrap"><table><tbody>
            {run.assets.slice(-100).reverse().map((a) => (
              <tr key={a.host}><td className="mono">{a.host}</td><td className="mono muted">{a.dangling_cname ? t("hosts.dangling") : [...a.ipv4, ...a.ipv6].slice(0, 3).join(", ")}</td></tr>
            ))}
          </tbody></table></div>
        </section>
      )}
    </>
  );
}
