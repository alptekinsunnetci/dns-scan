import { type ReactNode, useState } from "react";
import { api } from "../api";
import { useLang } from "../i18n";
import type { Bootstrap, Config } from "../types";
import { Check, ErrorNote, Field, message } from "../ui";

export function SettingsView({ boot, config, onSave }: { boot: Bootstrap; config: Config; onSave: (c: Config) => Promise<void> }) {
  const { t } = useLang();
  const [c, setC] = useState(config);
  const [scope, setScope] = useState(config.scope.authorized_domains.join("\n"));
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState("");
  const draft: Config = { ...c, scope: { authorized_domains: scope.split(/[\s,]+/).filter(Boolean) } };
  const dirty = JSON.stringify(draft) !== JSON.stringify(config);

  const edit = <K extends keyof Config>(section: K, patch: Partial<Config[K]>) => {
    setSaved(false);
    setC((v) => ({ ...v, [section]: { ...v[section], ...patch } }));
  };
  // Appearance applies at once; there is nothing to get wrong.
  const appearance = async (patch: Partial<Config["desktop"]>) => {
    edit("desktop", patch);
    try {
      await onSave({ ...config, desktop: { ...config.desktop, ...patch } });
    } catch (e) {
      setError(message(e));
    }
  };
  const save = async () => {
    setError("");
    try {
      await onSave(draft);
      setSaved(true);
    } catch (e) {
      setError(message(e));
    }
  };
  const number = (label: string, value: number, set: (n: number) => void, hint?: string) => (
    <Field label={label} hint={hint}>{(id) => <input id={id} type="number" min={0} value={value} onChange={(e) => set(Math.max(0, Math.trunc(Number(e.target.value))))} />}</Field>
  );
  const group = (title: string, children: ReactNode) => <section className="group"><h2>{title}</h2><div>{children}</div></section>;

  return (
    <>
      <h1>{t("set.title")}</h1>
      <ErrorNote error={error} onClose={() => setError("")} />
      {group(t("set.app"), <>
        <Field label={t("set.lang")}>{(id) => <select id={id} value={c.desktop.language} onChange={(e) => appearance({ language: e.target.value as Config["desktop"]["language"] })}>
          <option value="auto">{t("set.lang.auto")}</option><option value="tr">Türkçe</option><option value="en">English</option></select>}</Field>
        <Field label={t("set.theme")}>{(id) => <select id={id} value={c.desktop.theme} onChange={(e) => appearance({ theme: e.target.value as Config["desktop"]["theme"] })}>
          <option value="system">{t("set.theme.system")}</option><option value="light">{t("set.theme.light")}</option><option value="dark">{t("set.theme.dark")}</option></select>}</Field>
      </>)}
      {group(t("set.dns"), <>
        <Field label={t("set.transport")} hint={t("set.transport.d")}>{(id) => <select id={id} value={c.dns.transport} onChange={(e) => edit("dns", { transport: e.target.value })}>
          <option value="udp">UDP</option><option value="tcp">TCP</option><option value="dot">DNS over TLS</option><option value="doh">DNS over HTTPS</option></select>}</Field>
        <Field label={t("set.timeout")} hint={t("set.timeout.d")}>{(id) => <input id={id} className="short" value={c.dns.timeout} onChange={(e) => edit("dns", { timeout: e.target.value })} />}</Field>
        {number(t("set.retries"), c.dns.retries, (retries) => edit("dns", { retries }))}
        <Check checked={c.dns.prefer_ipv4} onChange={(v) => edit("dns", { prefer_ipv4: v })} label={t("set.v4")} />
        <Check checked={c.dns.prefer_ipv6} onChange={(v) => edit("dns", { prefer_ipv6: v })} label={t("set.v6")} />
      </>)}
      {group(t("set.limits"), <>
        {number(t("set.rate"), c.scanner.rate_limit, (rate_limit) => edit("scanner", { rate_limit }), t("set.zero"))}
        {number(t("set.global"), c.scanner.global_rate_limit, (global_rate_limit) => edit("scanner", { global_rate_limit }), t("set.zero"))}
        {number(t("set.concurrency"), c.scanner.concurrency, (concurrency) => edit("scanner", { concurrency }))}
      </>)}
      {group(t("set.discovery"), <>
        <Check checked={c.discovery.wildcard_detection} onChange={(v) => edit("discovery", { wildcard_detection: v })} label={t("set.wildcard")} />
        <Check checked={c.discovery.validate_records} onChange={(v) => edit("discovery", { validate_records: v })} label={t("set.validate")} />
        <Check checked={c.security.dnssec_validation} onChange={(v) => edit("security", { dnssec_validation: v })} label={t("set.dnssec")} />
        <div className="field"><span>{t("set.wordlist")}</span><div className="row">
          <span className="path">{c.discovery.wordlist || t("scan.wordlist.default")}</span>
          <button onClick={() => api.pickWordlist(t("set.wordlist")).then((p) => p && edit("discovery", { wordlist: p }), (e) => setError(message(e)))}>{t("scan.wordlist.pick")}</button>
          {c.discovery.wordlist && <button className="quiet" onClick={() => edit("discovery", { wordlist: "" })}>{t("scan.wordlist.reset")}</button>}
        </div></div>
      </>)}
      {group(t("set.scope"), <>
        <p className="muted" id="scope-hint">{t("set.scope.d")}</p>
        <textarea className="mono" rows={5} value={scope} aria-label={t("set.scope")} aria-describedby="scope-hint" spellCheck={false} onChange={(e) => { setSaved(false); setScope(e.target.value); }} />
      </>)}
      {group(t("set.files"), <>
        <dl className="files"><dt>{t("set.config")}</dt><dd className="mono">{boot.config_path}</dd><dt>{t("set.db")}</dt><dd className="mono">{config.storage.path}</dd></dl>
        <p className="muted">{t("set.version", { v: boot.version })}</p>
      </>)}
      {(dirty || saved) && (
        <div className="savebar" role="status">
          <span>{dirty ? t("set.unsaved") : t("set.saved")}</span>
          {dirty && <><button className="quiet" onClick={() => { setC(config); setScope(config.scope.authorized_domains.join("\n")); }}>{t("set.discard")}</button><button className="primary" onClick={save}>{t("set.save")}</button></>}
        </div>
      )}
    </>
  );
}
