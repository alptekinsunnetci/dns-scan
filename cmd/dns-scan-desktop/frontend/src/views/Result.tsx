import { useMemo, useState } from "react";
import { api } from "../api";
import { formatDate, formatDuration, type Key, useLang } from "../i18n";
import { type Audit, type Bootstrap, type Comparison, type Discovery, type DNSSEC, type Finding, type Intelligence, type RecordSet, type ScanJob, severities, type Severity } from "../types";
import { Copy, DomainName, Empty, ErrorNote, Host, Icon, Menu, message, Sev, Tabs } from "../ui";

type Tab = "summary" | "findings" | "hosts" | "records" | "network";

export function ResultView({ job, boot, back, onAgain }: { job: ScanJob; boot: Bootstrap; back: { label: string; run: () => void }; onAgain: (job: ScanJob) => void }) {
  const { t, lang } = useLang();
  const [tab, setTab] = useState<Tab>("summary");
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const tabs = [
    { key: "summary" as Tab, label: t("result.summary") },
    job.audit && { key: "findings" as Tab, label: t("result.findings"), count: job.audit.findings.length },
    job.discovery && { key: "hosts" as Tab, label: t("result.hosts"), count: job.discovery.assets.length },
    job.records && { key: "records" as Tab, label: t("result.records"), count: job.records.reduce((n, r) => n + r.records.length, 0) },
    job.intelligence && { key: "network" as Tab, label: t("result.network") },
  ].filter((x) => !!x);
  const save = (format: string) => async () => {
    setNote("");
    try {
      const path = await api.exportScan(job.id!, format, t("result.export.title"));
      if (path) setNote(t("result.exported", { path }));
    } catch (e) {
      setError(message(e));
    }
  };
  const took = new Date(job.finished_at).getTime() - new Date(job.started_at).getTime();

  return (
    <>
      <header className="resulthead">
        <div>
          <h1 className="domain"><DomainName name={job.domain} /></h1>
          <p className="muted">{t("result.meta", { date: formatDate(job.started_at, lang), time: formatDuration(took, lang), n: job.stats.queries.toLocaleString(lang) })}</p>
        </div>
        <div className="actions">
          <button className="quiet" onClick={back.run}>{back.label}</button>
          {job.kind === "scan" && <button onClick={() => onAgain(job)}>{t("scan.again")}</button>}
          {job.id && <Menu label={t("result.export")} items={["html", "json", "csv"].map((f) => ({ label: t(`result.export.${f}` as Key), run: save(f) }))} />}
        </div>
      </header>
      {note && <p className="note good" role="status"><Icon name="check" /><span>{note}</span></p>}
      <ErrorNote error={error} onClose={() => setError("")} />
      {job.status === "cancelled" && <p className="note"><Icon name="warn" /><span>{t("result.cancelled")}</span></p>}
      {job.status === "failed" && <p className="note bad"><Icon name="warn" /><span>{t("result.failed")}</span></p>}
      {job.errors.length > 0 && (
        <details className="note" open={job.status === "failed"}>
          <summary><Icon name="warn" />{t(job.errors.length === 1 ? "result.error1" : "result.errors", { n: job.errors.length })}</summary>
          <ul className="mono">{job.errors.map((e, i) => <li key={i}>{e.target}: {e.message}</li>)}</ul>
        </details>
      )}
      {tabs.length > 1 && <Tabs tabs={tabs} value={tab} onChange={setTab} />}
      <div role="tabpanel">
        {tab === "summary" && <Summary job={job} boot={boot} go={setTab} />}
        {tab === "findings" && job.audit && <Findings audit={job.audit} boot={boot} />}
        {tab === "hosts" && job.discovery && <Hosts d={job.discovery} />}
        {tab === "records" && job.records && <Records sets={job.records} />}
        {tab === "network" && job.intelligence && <Network n={job.intelligence} />}
      </div>
    </>
  );
}

function Summary({ job, boot, go }: { job: ScanJob; boot: Bootstrap; go: (t: Tab) => void }) {
  const { t } = useLang();
  const open = job.audit?.findings.filter((f) => f.severity !== "INFO") ?? [];
  const nets = useMemo(() => {
    const m = new Map<number, { name: string; ips: number }>();
    for (const i of job.intelligence?.ips ?? []) if (i.asn) m.set(i.asn, { name: i.as_name ?? "", ips: (m.get(i.asn)?.ips ?? 0) + 1 });
    return [...m].sort((a, b) => b[1].ips - a[1].ips);
  }, [job]);
  return (
    <>
      {job.audit && (
        <section>
          <ul className="tally">
            {severities.map((s) => <li key={s} className={job.audit!.counts[s] ? s.toLowerCase() : "zero"}><b>{job.audit!.counts[s] ?? 0}</b>{t(("sev." + s) as Key)}</li>)}
          </ul>
          <h2>{t("result.attention")}</h2>
          {open.length === 0 ? <p className="ok"><Icon name="check" />{t("result.nofindings")}</p> : open.slice(0, 5).map((f, i) => <FindingItem key={i} f={f} boot={boot} />)}
          {open.length > 5 && <button className="quiet" onClick={() => go("findings")}>{t("result.showall")}</button>}
        </section>
      )}
      {job.audit?.dnssec && <Chain d={job.audit.dnssec} />}
      <div className="two">
        {nets.length > 0 && (
          <section><h2>{t("net.network")}</h2>
            <ul className="plain">{nets.slice(0, 6).map(([asn, v]) => <li key={asn}><span className="mono tag">AS{asn}</span> {v.name} <span className="muted num">{v.ips} IP</span></li>)}</ul>
          </section>
        )}
        {job.intelligence?.registration && <RegistrationInfo n={job.intelligence} />}
      </div>
      {!job.audit && job.records && <Records sets={job.records} />}
      {!job.audit && !job.records && job.discovery && <Hosts d={job.discovery} />}
    </>
  );
}

function Chain({ d }: { d: DNSSEC }) {
  const { t, lang } = useLang();
  return (
    <section>
      <h2>{t("dnssec.title")}</h2>
      <ol className="chain">
        {d.chain.map((s, i) => (
          <li key={i} className={`${s.status} to-${d.chain[i + 1]?.status ?? "end"}`}>
            <b className="mono">{s.zone === "." ? t("dnssec.root") : s.zone}</b>
            <span className="state">{t(`dnssec.${s.status}` as Key)}</span>
            {s.key_tags.length > 0 && <small>{s.algorithms.join(", ")}<br />{t("dnssec.keys", { tags: s.key_tags.join(", ") })}</small>}
          </li>
        ))}
      </ol>
      {d.status === "secure" && d.signature_expires && <p className="muted">{t("dnssec.expires", { date: formatDate(d.signature_expires, lang) })}</p>}
      {(d.status === "bogus" || d.status === "indeterminate") && <p className="muted mono">{d.reason}</p>}
    </section>
  );
}

function FindingItem({ f, boot }: { f: Finding; boot: Bootstrap }) {
  const { t, lang } = useLang();
  const x = boot.rules[lang][f.rule_id] ?? f;
  return (
    <details className={"finding " + f.severity.toLowerCase()}>
      <summary>
        <Sev s={f.severity} />
        <span className="title">{x.title}</span>
        <span className="asset mono">{f.asset}</span>
      </summary>
      <div className="body">
        <p>{x.description}</p>
        {x.remediation && <><h4>{t("finding.fix")}</h4><p>{x.remediation}</p></>}
        {f.evidence.length > 0 && <><h4>{t("finding.evidence")}</h4><ul className="evidence mono">{f.evidence.map((e, i) => <li key={i}>{e}</li>)}</ul></>}
        <p className="muted"><span className="mono">{f.rule_id}</span>{f.kind === "confirmed" && <> · {t("finding.confirmed")}: {t("finding.confirmed.d")}</>}</p>
      </div>
    </details>
  );
}

function Findings({ audit, boot }: { audit: Audit; boot: Bootstrap }) {
  const { t } = useLang();
  const [cat, setCat] = useState("all");
  const [sev, setSev] = useState<Severity | "">("");
  const cats = ["DNSSEC", "Email", "Certificates", "Nameservers", "Zone"].filter((c) => audit.findings.some((f) => f.category === c));
  const shown = audit.findings.filter((f) => (cat === "all" || f.category === cat) && (!sev || f.severity === sev));
  return (
    <>
      <div className="filters">
        {["all", ...cats].map((c) => <button key={c} className="chip" aria-pressed={c === cat} onClick={() => setCat(c)}>{t(`cat.${c}` as Key)}</button>)}
        <span className="gap" />
        {severities.filter((s) => audit.counts[s] > 0).map((s) => <button key={s} className="chip" aria-pressed={s === sev} onClick={() => setSev(s === sev ? "" : s)}>{t(("sev." + s) as Key)}</button>)}
      </div>
      {shown.map((f, i) => <FindingItem key={f.rule_id + f.asset + i} f={f} boot={boot} />)}
      {shown.length === 0 && <Empty>{t("finding.none")}</Empty>}
    </>
  );
}

function Hosts({ d }: { d: Discovery }) {
  const { t, lang } = useLang();
  const [filter, setFilter] = useState("");
  const [limit, setLimit] = useState(200);
  const q = filter.trim().toLowerCase();
  const shown = useMemo(() => d.assets.filter((a) => !q || [a.host, ...a.ipv4, ...a.ipv6, ...a.cname_chain].some((v) => v.includes(q))), [d, q]);
  return (
    <section>
      <div className="filters">
        <input type="search" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder={t("hosts.filter")} aria-label={t("hosts.filter")} />
        <span className="muted">{t("hosts.checked", { n: d.candidates.toLocaleString(lang) })}</span>
      </div>
      {d.wildcards.map((w) => <p key={w.base} className="note"><Icon name="warn" /><span>{t("hosts.wildcard", { base: w.base, n: d.suppressed_by_wildcard })}</span></p>)}
      {d.sources.filter((s) => s.error).map((s) => <p key={s.name} className="note"><Icon name="warn" /><span>{t("hosts.sourcefail", { name: s.name, error: s.error! })}</span></p>)}
      {shown.length === 0 ? <Empty>{t("hosts.none")}</Empty> : (
        <div className="tablewrap"><table>
          <thead><tr><th>{t("hosts.host")}</th><th>{t("hosts.address")}</th><th>{t("hosts.source")}</th></tr></thead>
          <tbody>
            {shown.slice(0, limit).map((a) => (
              <tr key={a.host}>
                <td className="mono"><Host name={a.host} />{!a.validated && !a.dangling_cname && <small className="warn">{t("hosts.unconfirmed")}</small>}</td>
                <td className="mono">
                  {a.cname_chain.length > 0 && <div className="muted">→ {a.cname_chain.join(" → ")}</div>}
                  {a.dangling_cname ? <span className="warn">{t("hosts.dangling")}</span> : [...a.ipv4, ...a.ipv6].map((ip) => <div key={ip}>{ip}</div>)}
                </td>
                <td>{a.sources.map((s) => (s === "wordlist" ? t("source.wordlist") : s)).join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table></div>
      )}
      {shown.length > limit && <button className="quiet" onClick={() => setLimit(limit + 500)}>{t("hosts.more", { n: Math.min(500, shown.length - limit) })}</button>}
    </section>
  );
}

export function Records({ sets }: { sets: RecordSet[] }) {
  const { t } = useLang();
  const rows = sets.flatMap((s) => s.records);
  const empty = sets.filter((s) => s.records.length === 0 && (s.status === "NOERROR" || s.status === "NXDOMAIN")).map((s) => s.type);
  return (
    <section>
      {rows.length === 0 ? <Empty>{t("records.none")}</Empty> : (
        <div className="tablewrap"><table className="records">
          <thead><tr><th>{t("records.type")}</th><th>{t("records.name")}</th><th className="right">{t("records.ttl")}</th><th>{t("records.value")}</th><th /></tr></thead>
          <tbody>
            {rows.map((r, i) => (
              <tr key={i}>
                <td>{(i === 0 || rows[i - 1].type !== r.type) && <span className="tag mono">{r.type}</span>}</td>
                <td className="mono">{r.domain}</td>
                <td className="right num muted">{r.ttl}</td>
                <td className="mono value">{r.value}</td>
                <td><Copy text={r.value} /></td>
              </tr>
            ))}
          </tbody>
        </table></div>
      )}
      {rows.length > 0 && empty.length > 0 && <p className="muted">{t("records.empty", { types: empty.join(", ") })}</p>}
    </section>
  );
}

export function ComparisonTable({ items }: { items: Comparison[] }) {
  const { t, lang } = useLang();
  return (
    <div className="tablewrap"><table>
      <tbody>
        {items.flatMap((c) => c.answers.map((a, i) => (
          <tr key={c.type + a.resolver + i} className={i === 0 ? "first" : "cont"}>
            <td>{i === 0 && <><span className="tag mono">{c.type}</span> <span className={c.consistent ? "ok inline" : "warn"}>{c.consistent ? t("net.same") : t("net.differ")}</span></>}</td>
            <td className="mono">{a.resolver}</td>
            <td className="right num muted">{a.error ? "" : formatDuration(a.latency_ms, lang)}</td>
            <td className="mono value">{a.error ? <span className="warn">{a.error}</span> : a.values.length ? a.values.join(", ") : <span className="muted">{a.status === "NOERROR" ? t("net.norecords") : a.status}</span>}</td>
          </tr>
        )))}
      </tbody>
    </table></div>
  );
}

function RegistrationInfo({ n }: { n: Intelligence }) {
  const { t, lang } = useLang();
  const r = n.registration!;
  return (
    <section>
      <h2>{t("net.registration")}</h2>
      <dl>
        {r.registrar && <><dt>{t("net.registrar")}</dt><dd>{r.registrar}</dd></>}
        {r.created && <><dt>{t("net.created")}</dt><dd>{formatDate(r.created, lang, false)}</dd></>}
        {r.updated && <><dt>{t("net.updated")}</dt><dd>{formatDate(r.updated, lang, false)}</dd></>}
        {r.expires && <><dt>{t("net.expires")}</dt><dd>{formatDate(r.expires, lang, false)}</dd></>}
        {r.status.length > 0 && <><dt>{t("net.status")}</dt><dd>{r.status.join(", ")}</dd></>}
      </dl>
      <p className="muted small">{t("net.source", { source: r.provenance.source, date: formatDate(r.provenance.retrieved_at, lang) })}</p>
    </section>
  );
}

function Network({ n }: { n: Intelligence }) {
  const { t, lang } = useLang();
  const slowest = Math.max(1, ...n.nameservers.map((x) => x.latency_ms));
  return (
    <>
      {n.ips.length > 0 && (
        <section>
          <h2>{t("net.addresses")}</h2>
          <div className="tablewrap"><table>
            <thead><tr><th>IP</th><th>{t("net.network")}</th><th>{t("net.ptr")}</th><th>{t("net.usedby")}</th></tr></thead>
            <tbody>
              {n.ips.map((i) => (
                <tr key={i.ip}>
                  <td className="mono"><Host name={i.ip} /></td>
                  <td>{i.asn ? <><span className="tag mono">AS{i.asn}</span> <span className="asname">{i.as_name}</span>{i.prefix && <small className="mono muted">{i.prefix}</small>}</> : <span className="muted">{i.special || i.error}</span>}</td>
                  <td className="mono">{i.ptr.map((p) => <div key={p}><Host name={p} /></div>)}{i.ptr.length > 0 && !i.forward_verified && <small className="warn">{t("net.unconfirmed")}</small>}</td>
                  <td className="mono">{i.hosts.slice(0, 4).map((h) => <div key={h}><Host name={h} /></div>)}{i.hosts.length > 4 && <small className="muted">+{i.hosts.length - 4}</small>}</td>
                </tr>
              ))}
            </tbody>
          </table></div>
          <p className="muted small">{t("net.source", { source: n.ips[0].provenance.source, date: formatDate(n.ips[0].provenance.retrieved_at, lang) })}</p>
        </section>
      )}
      {n.nameservers.length > 0 && (
        <section>
          <h2>{t("net.nameservers")}</h2>
          <div className="tablewrap"><table>
            <thead><tr><th>{t("hosts.host")}</th><th>{t("hosts.address")}</th><th className="right">{t("net.serial")}</th><th className="latency">{t("net.latency")}</th></tr></thead>
            <tbody>
              {n.nameservers.map((s) => (
                <tr key={s.host}>
                  <td className="mono">{s.host}</td>
                  <td className="mono">{[...s.ipv4, ...s.ipv6].map((ip) => <div key={ip}>{ip}</div>)}</td>
                  <td className="right num">{s.soa_serial || ""}</td>
                  <td>{s.error ? <span className="warn">{s.error}</span> : <><span className="meter"><i style={{ width: `${(100 * s.latency_ms) / slowest}%` }} /></span><span className="num">{formatDuration(s.latency_ms, lang)}</span>{!s.authoritative && <small className="warn">{t("net.notauth")}</small>}</>}</td>
                </tr>
              ))}
            </tbody>
          </table></div>
        </section>
      )}
      <div className="two">
        <section>
          <h2>{t("net.families")}</h2>
          <dl>
            {n.address_families.map((f) => (
              <div key={f.role} className="pair"><dt>{t(`net.role.${f.role}`)}</dt>
                <dd>{f.ipv4 + f.ipv6 === 0 ? <span className="muted">{t("net.none")}</span> : <>{f.ipv4 ? `${f.ipv4} IPv4` : <span className="warn">{t("net.no4")}</span>}, {f.ipv6 ? `${f.ipv6} IPv6` : <span className="warn">{t("net.no6")}</span>}</>}</dd></div>
            ))}
          </dl>
        </section>
        {n.registration && <RegistrationInfo n={n} />}
      </div>
      {n.resolver_comparison.length > 0 && <section><h2>{t("net.compare")}</h2><ComparisonTable items={n.resolver_comparison} /></section>}
    </>
  );
}
