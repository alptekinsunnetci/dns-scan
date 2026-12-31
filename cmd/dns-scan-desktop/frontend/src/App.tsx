import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, on, type ScanRequest } from "./api";
import { LangContext, resolveLang, translator } from "./i18n";
import type { Asset, Bootstrap, Config, ScanJob, StageState } from "./types";
import { ErrorNote, Icon, message } from "./ui";
import { HistoryView } from "./views/History";
import { LookupView } from "./views/Lookup";
import { MonitorView } from "./views/Monitor";
import { ResolversView } from "./views/Resolvers";
import { ResultView } from "./views/Result";
import { RunningView, ScanForm } from "./views/Scan";
import { SettingsView } from "./views/Settings";

const pages = ["scan", "lookup", "history", "monitor", "resolvers", "settings"] as const;
type Page = (typeof pages)[number];

export interface Running { key: string; request: ScanRequest; stages: StageState[]; assets: Asset[]; stopping: boolean }

export function App() {
  const [boot, setBoot] = useState<Bootstrap>();
  const [config, setConfig] = useState<Config>();
  const [page, setPage] = useState<Page>("scan");
  const [running, setRunning] = useState<Running>();
  const [result, setResult] = useState<ScanJob>();
  const [opened, setOpened] = useState<ScanJob>(); // from the history
  const [prefill, setPrefill] = useState<ScanRequest>();
  const [error, setError] = useState("");
  const [dismissed, setDismissed] = useState(false);

  useEffect(() => {
    api.bootstrap().then((b) => { setBoot(b); setConfig(b.config); }, (e) => setError(message(e)));
  }, []);

  useEffect(() => on("scan:update", (u) => setRunning((r) => (r && r.key === u.key ? { ...r, stages: u.stages, assets: u.assets.length ? [...r.assets, ...u.assets] : r.assets } : r))), []);
  // The done event can arrive before startScan returns, so remember it.
  const finished = useRef(new Set<string>());
  useEffect(() => on("scan:done", (d) => {
    finished.current.add(d.key);
    setRunning(undefined);
    if (d.job) setResult(d.job);
    if (d.error) setError(d.error);
  }), []);

  const lang = resolveLang(config?.desktop.language ?? "auto");
  const ctx = useMemo(() => ({ lang, t: translator(lang) }), [lang]);
  const { t } = ctx;
  useEffect(() => { document.documentElement.lang = lang; }, [lang]);
  useEffect(() => {
    const media = matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      const theme = config?.desktop.theme ?? "system";
      document.documentElement.dataset.theme = theme === "system" ? (media.matches ? "dark" : "light") : theme;
    };
    apply();
    media.addEventListener("change", apply);
    return () => media.removeEventListener("change", apply);
  }, [config?.desktop.theme]);

  const start = useCallback(async (request: ScanRequest) => {
    setError("");
    try {
      const key = await api.startScan(request);
      if (!finished.current.has(key)) setRunning({ key, request, stages: [], assets: [], stopping: false });
      setResult(undefined);
      setPrefill(undefined);
      if (request.remember) api.bootstrap().then((b) => setConfig(b.config), () => {});
    } catch (e) {
      setError(message(e));
    }
  }, []);

  const openScan = useCallback(async (id: string) => {
    try {
      setOpened(await api.getScan(id));
      setPage("history");
    } catch (e) {
      setError(message(e));
    }
  }, []);

  const save = useCallback(async (c: Config) => {
    setConfig(await api.saveConfig(c));
    setBoot((b) => b && { ...b, config_error: "" });
  }, []);

  if (!boot || !config) return error ? <main><ErrorNote error={error} /></main> : null;

  const again = (job: ScanJob) => {
    setPrefill({ domain: job.domain, options: job.options, authorized: false, remember: false });
    setResult(undefined);
    setPage("scan");
  };

  let view;
  switch (page) {
    case "scan":
      view = running ? <RunningView run={running} onStop={() => { setRunning({ ...running, stopping: true }); void api.cancelScan(running.key); }} />
        : result ? <ResultView key={result.id ?? result.started_at} job={result} boot={boot} back={{ label: t("scan.new"), run: () => setResult(undefined) }} onAgain={again} />
        : <ScanForm config={config} prefill={prefill} onStart={start} onOpen={openScan} onHistory={() => { setOpened(undefined); setPage("history"); }} />;
      break;
    case "lookup": view = <LookupView boot={boot} />; break;
    case "history":
      view = opened ? <ResultView key={opened.id} job={opened} boot={boot} back={{ label: t("result.back"), run: () => setOpened(undefined) }} onAgain={again} />
        : <HistoryView onOpen={openScan} />;
      break;
    case "monitor": view = <MonitorView config={config} onOpen={openScan} />; break;
    case "resolvers": view = <ResolversView config={config} onSave={save} />; break;
    case "settings": view = <SettingsView boot={boot} config={config} onSave={save} />; break;
  }

  return (
    <LangContext.Provider value={ctx}>
      <nav>
        <div className="brand"><Mark />DNS-SCAN</div>
        {pages.map((p) => (
          <button key={p} className={p === "settings" ? "last" : undefined} aria-current={p === page ? "page" : undefined}
            onClick={() => { if (p === "history" && page === "history") setOpened(undefined); setPage(p); }}>
            <Icon name={p} />{t(`nav.${p}`)}
            {p === "scan" && running && <span className="pulse" role="img" aria-label={t("nav.running")} />}
          </button>
        ))}
      </nav>
      <main>
        <div className="content">
          {!dismissed && boot.config_error && <ErrorNote error={`${t("err.config")} ${boot.config_error}`} onClose={() => setDismissed(true)} />}
          {boot.store_error && <ErrorNote error={`${t("err.store")} ${boot.store_error}`} />}
          <ErrorNote error={error} onClose={() => setError("")} />
          {view}
        </div>
      </main>
    </LangContext.Provider>
  );
}

// Mark: a name tree, from one root to its leaves.
function Mark() {
  return (
    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
      <path d="M12 6v5M12 11 5 17M12 11l7 6M12 11v6" />
      <g fill="currentColor" stroke="none"><circle cx="12" cy="4.5" r="2.7" /><circle cx="5" cy="19" r="2.2" /><circle cx="12" cy="19" r="2.2" /><circle cx="19" cy="19" r="2.2" /></g>
    </svg>
  );
}
