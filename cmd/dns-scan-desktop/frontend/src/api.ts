import type { Bootstrap, Change, Comparison, Config, Monitor, Resolver, ResolverHealth, ScanDone, ScanJob, ScanOptions, ScanSummary, ScanUpdate } from "./types";

type Bound = Record<string, (...args: unknown[]) => Promise<unknown>>;
declare global {
  interface Window {
    go?: { desktop: { App: Bound } };
    runtime?: { EventsOn(name: string, fn: (data: never) => void): () => void };
  }
}

// In the application, Wails injects window.go. In a browser (uidev), the same
// methods are reached over HTTP.
async function call<T>(method: string, ...args: unknown[]): Promise<T> {
  if (window.go) {
    try {
      return (await window.go.desktop.App[method](...args)) as T;
    } catch (e) {
      throw new Error(e instanceof Error ? e.message : String(e));
    }
  }
  const res = await fetch("/rpc/" + method, { method: "POST", headers: { "X-DNS-Scan": "1" }, body: JSON.stringify(args) });
  const body = await res.json();
  if (!res.ok) throw new Error(body);
  return body as T;
}

export interface Events {
  "scan:update": ScanUpdate;
  "scan:done": ScanDone;
  "monitor:run": { domain: string; changes: number; error: string };
}

let source: EventSource | undefined;

export function on<K extends keyof Events>(name: K, fn: (data: Events[K]) => void): () => void {
  if (window.runtime) return window.runtime.EventsOn(name, fn as (data: never) => void);
  source ??= new EventSource("/events");
  const listener = (e: MessageEvent<string>) => {
    const m = JSON.parse(e.data);
    if (m.event === name) fn(m.data);
  };
  source.addEventListener("message", listener);
  return () => source?.removeEventListener("message", listener);
}

export interface ScanRequest { domain: string; options: ScanOptions; authorized: boolean; remember: boolean }
export interface MonitorRequest { domain: string; minutes: number; discovery: boolean; webhook: string; authorized: boolean }

export const api = {
  bootstrap: () => call<Bootstrap>("Bootstrap"),
  saveConfig: (c: Config) => call<Config>("SaveConfig", c),
  startScan: (r: ScanRequest) => call<string>("StartScan", r),
  cancelScan: (key: string) => call<null>("CancelScan", key),
  lookup: (name: string, types: string[]) => call<ScanJob>("Lookup", name, types),
  compare: (name: string, type: string) => call<Comparison>("Compare", name, type),
  resolvers: () => call<Resolver[]>("Resolvers"),
  testResolvers: () => call<ResolverHealth[]>("TestResolvers"),
  listScans: (domain = "") => call<ScanSummary[]>("ListScans", domain),
  getScan: (id: string) => call<ScanJob>("GetScan", id),
  deleteScan: (id: string) => call<null>("DeleteScan", id),
  exportScan: (id: string, format: string, title: string) => call<string>("ExportScan", id, format, title),
  pickWordlist: (title: string) => call<string>("PickWordlist", title),
  listMonitors: () => call<Monitor[]>("ListMonitors"),
  addMonitor: (r: MonitorRequest) => call<null>("AddMonitor", r),
  runMonitor: (domain: string) => call<null>("RunMonitor", domain),
  deleteMonitor: (domain: string) => call<null>("DeleteMonitor", domain),
  listChanges: (domain = "") => call<Change[]>("ListChanges", domain),
};
