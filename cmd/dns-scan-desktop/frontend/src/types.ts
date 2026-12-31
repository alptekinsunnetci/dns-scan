// Mirrors the JSON of internal/core/models and internal/desktop.
export type Severity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export const severities: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

export interface DNSRecord { domain: string; type: string; ttl: number; value: string; resolver: string }
export interface RecordSet { name: string; type: string; status: string; records: DNSRecord[]; resolver?: string; duration_ms: number; authenticated: boolean; error?: string }
export interface Resolver { name: string; address: string; transport: string; tls_name?: string; source?: string }
export interface ResolverHealth { resolver: Resolver; healthy: boolean; probes: number; failures: number; min_ms: number; avg_ms: number; max_ms: number; jitter_ms: number; validates_dnssec: boolean; error?: string }
export interface Asset { host: string; ipv4: string[]; ipv6: string[]; cname_chain: string[]; dangling_cname: boolean; sources: string[]; validated: boolean }
export interface Discovery { assets: Asset[]; wildcards: { base: string; values: string[] }[]; sources: { name: string; found: number; error?: string }[]; candidates: number; suppressed_by_wildcard: number; failed: number }
export interface Finding { rule_id: string; severity: Severity; kind: string; category: string; title: string; description: string; asset: string; evidence: string[]; remediation?: string }
export interface DNSSECStep { zone: string; status: string; key_tags: number[]; algorithms: string[]; ds_tags: number[]; detail: string }
export interface DNSSEC { status: string; reason: string; chain: DNSSECStep[]; signature_expires?: string }
export interface Audit { findings: Finding[]; counts: Record<Severity, number>; dnssec?: DNSSEC }
export interface IPInfo { ip: string; hosts: string[]; asn?: number; as_name?: string; prefix?: string; country?: string; special?: string; ptr: string[]; forward_verified: boolean; provenance: { source: string; retrieved_at: string }; error?: string }
export interface Nameserver { host: string; ipv4: string[]; ipv6: string[]; asns: number[]; authoritative: boolean; soa_serial?: number; latency_ms: number; error?: string }
export interface Comparison { name: string; type: string; consistent: boolean; answers: { resolver: string; status: string; values: string[]; latency_ms: number; error?: string }[] }
export interface Family { role: "web" | "nameservers" | "mail"; ipv4: number; ipv6: number; ipv4_asns: number[]; ipv6_asns: number[] }
export interface Registration { registrar?: string; created?: string; updated?: string; expires?: string; status: string[]; provenance: { source: string; retrieved_at: string } }
export interface Intelligence { ips: IPInfo[]; nameservers: Nameserver[]; address_families: Family[]; resolver_comparison: Comparison[]; registration?: Registration }
export interface ScanOptions { records: boolean; discovery: boolean; audit: boolean; intelligence: boolean; types?: string[]; wordlist?: string; passive?: boolean; recursive_depth?: number; axfr?: boolean; dkim_selectors?: string[]; rdap?: boolean }
export interface ScanJob {
  id?: string; kind: string; domain: string; status: "completed" | "cancelled" | "failed"; options: ScanOptions; started_at: string; finished_at: string;
  records?: RecordSet[]; discovery?: Discovery; audit?: Audit; intelligence?: Intelligence;
  stats: { queries: number; cache_hits: number }; errors: { stage: string; target?: string; message: string }[];
}
export interface ScanSummary { id: string; kind: string; domain: string; status: string; started_at: string; finished_at: string; records: number; assets: number; findings: Partial<Record<Severity, number>> }
export interface Monitor { domain: string; interval_ms: number; discovery: boolean; webhook?: string; last_run?: string; next_run: string; last_error?: string }
export interface Change { domain: string; scan_id: string; action: "added" | "removed"; type: string; name: string; value: string; detected_at: string }

export interface ResolverConfig { endpoint: string; name?: string; timeout?: string; retries?: number }
export interface Config {
  app: { name: string; log_level: string };
  dns: { resolvers: ResolverConfig[]; use_system_resolvers: boolean; transport: string; timeout: string; retries: number; prefer_ipv4: boolean; prefer_ipv6: boolean; cache_size: number };
  scanner: { concurrency: number; rate_limit: number; global_rate_limit: number; max_retries: number };
  discovery: { wildcard_detection: boolean; validate_records: boolean; wordlist: string };
  security: { dnssec_validation: boolean; dkim_selectors: string[] };
  scope: { authorized_domains: string[] };
  storage: { driver: string; path: string };
  output: { format: string; color: string };
  desktop: { language: "auto" | "en" | "tr"; theme: "system" | "light" | "dark" };
}
export interface RuleText { title: string; description: string; remediation: string }
export interface Bootstrap { version: string; config: Config; config_path: string; config_error: string; store_error: string; types: string[]; default_types: string[]; rules: Record<"en" | "tr", Record<string, RuleText>> }
export interface StageState { stage: string; state: "running" | "done"; done: number; total: number }
export interface ScanUpdate { key: string; stages: StageState[]; assets: Asset[] }
export interface ScanDone { key: string; job: ScanJob | null; error: string }
