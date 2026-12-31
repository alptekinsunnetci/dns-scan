import { type FormEvent, useCallback, useEffect, useState } from "react";
import { api } from "../api";
import { useLang } from "../i18n";
import type { Config, Resolver, ResolverHealth } from "../types";
import { Check, ErrorNote, message } from "../ui";

const id = (r: Resolver) => r.transport + r.address;

export function ResolversView({ config, onSave }: { config: Config; onSave: (c: Config) => Promise<void> }) {
  const { t } = useLang();
  const [list, setList] = useState<Resolver[]>([]);
  const [health, setHealth] = useState<Record<string, ResolverHealth>>({});
  const [testing, setTesting] = useState(false);
  const [endpoint, setEndpoint] = useState("");
  const [error, setError] = useState("");
  const load = useCallback(() => api.resolvers().then(setList, (e) => setError(message(e))), []);
  useEffect(() => { void load(); }, [load, config]);

  const save = async (dns: Partial<Config["dns"]>) => {
    setError("");
    try {
      await onSave({ ...config, dns: { ...config.dns, ...dns } });
      return true;
    } catch (e) {
      setError(message(e));
      return false;
    }
  };
  const test = async () => {
    setTesting(true);
    setError("");
    try {
      const h = await api.testResolvers();
      setHealth(Object.fromEntries(h.map((x) => [id(x.resolver), x])));
    } catch (e) {
      setError(message(e));
    }
    setTesting(false);
  };
  const add = async (e: FormEvent) => {
    e.preventDefault();
    if (await save({ resolvers: [...config.dns.resolvers, { endpoint: endpoint.trim() }] })) setEndpoint("");
  };
  const configured = list.filter((r) => r.source === "config");
  const scale = Math.max(1, ...Object.values(health).map((h) => h.max_ms));

  return (
    <>
      <div className="sectionhead"><h1>{t("res.title")}</h1><button className="primary" onClick={test} disabled={testing}>{testing ? t("res.testing") : t("res.test")}</button></div>
      <p className="lead">{t("res.lead")}</p>
      <ErrorNote error={error} onClose={() => setError("")} />
      <div className="tablewrap"><table>
        <thead><tr><th>{t("res.name")}</th><th>{t("res.transport")}</th><th className="latency">{t("res.latency")}</th><th>{t("res.answered")}</th><th>{t("res.dnssec")}</th><th /></tr></thead>
        <tbody>
          {list.map((r) => {
            const h = health[id(r)];
            const i = configured.indexOf(r);
            const ok = h && h.failures < h.probes;
            return (
              <tr key={id(r)}>
                <td className="mono">{r.name}{r.name !== r.address && !r.address.startsWith(r.name + ":53") && <small className="muted">{r.address}</small>}</td>
                <td className="mono">{{ udp: "UDP", tcp: "TCP", dot: "DoT", doh: "DoH" }[r.transport]}</td>
                <td>{ok ? (
                  <span title={t("res.range", { min: Math.round(h.min_ms), max: Math.round(h.max_ms), avg: Math.round(h.avg_ms) })}>
                    <span className="range"><i style={{ left: `${(100 * h.min_ms) / scale}%`, right: `${100 - (100 * h.max_ms) / scale}%` }} /><b style={{ left: `${(100 * h.avg_ms) / scale}%` }} /></span>
                    <span className="num">{Math.round(h.avg_ms)} ms</span>
                  </span>
                ) : h ? <span className="warn">{h.error}</span> : ""}</td>
                <td className={"num" + (h && !h.healthy ? " warn" : "")}>{h && `${h.probes - h.failures} / ${h.probes}`}</td>
                <td>{ok && (h.validates_dnssec ? <span className="ok inline">{t("res.yes")}</span> : t("res.no"))}</td>
                <td className="right">{r.source === "system" ? <span className="muted">{t("res.fromsystem")}</span>
                  : <button className="quiet" disabled={list.length === 1} onClick={() => save({ resolvers: config.dns.resolvers.filter((_, n) => n !== i) })}>{t("res.remove")}</button>}</td>
              </tr>
            );
          })}
        </tbody>
      </table></div>
      <form className="inlineform" onSubmit={add}>
        <input className="mono" value={endpoint} onChange={(e) => setEndpoint(e.target.value)} placeholder={t("res.ph")} aria-label={t("res.add")} spellCheck={false} />
        <button disabled={!endpoint.trim()}>{t("res.addbtn")}</button>
      </form>
      <Check checked={config.dns.use_system_resolvers} onChange={(v) => save({ use_system_resolvers: v })} label={t("res.system")} />
    </>
  );
}
