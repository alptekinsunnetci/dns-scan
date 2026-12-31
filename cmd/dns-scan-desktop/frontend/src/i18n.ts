import { createContext, useContext } from "react";

const en = {
  "nav.scan": "Scan", "nav.lookup": "Lookup", "nav.history": "History", "nav.monitor": "Monitoring", "nav.resolvers": "Resolvers", "nav.settings": "Settings",
  "nav.running": "Scan in progress",

  "scan.title": "Scan a domain", "scan.placeholder": "example.com", "scan.start": "Start scan", "scan.domain": "Domain",
  "scan.what": "What to check",
  "scan.records": "DNS records", "scan.records.d": "Addresses, mail, nameservers, TXT and more",
  "scan.discovery": "Subdomains", "scan.discovery.d": "Find hosts below the domain",
  "scan.audit": "Security audit", "scan.audit.d": "DNSSEC, SPF, DKIM, DMARC, CAA, nameservers",
  "scan.intelligence": "Network", "scan.intelligence.d": "ASN, prefix, latency, registration",
  "scan.options": "Options",
  "scan.passive": "Search certificate logs", "scan.passive.d": "Sends the domain name to crt.sh and Cert Spotter.",
  "scan.depth": "Search below found hosts", "scan.depth.0": "No", "scan.depth.1": "1 level", "scan.depth.n": "{n} levels", "scan.depth.d": "Each level checks the whole wordlist again for every host.",
  "scan.wordlist": "Wordlist", "scan.wordlist.default": "Built-in list", "scan.wordlist.pick": "Choose file…", "scan.wordlist.reset": "Use built-in list",
  "scan.axfr": "Test zone transfers", "scan.axfr.d": "Asks each nameserver for the complete zone.",
  "scan.selectors": "Additional DKIM selectors", "scan.selectors.ph": "selector1, mail2026",
  "scan.rdap": "Query registration data", "scan.rdap.d": "Sends the domain name to rdap.org and its registry.",
  "scan.authorize": "I own this domain or am authorized to assess it",
  "scan.authorize.d": "Subdomain search and audit send active queries to its infrastructure.",
  "scan.authorized": "{domain} is on your list of authorized domains.",
  "scan.remember": "Remember for this domain and its subdomains",
  "scan.recent": "Recent scans", "scan.all": "All scans",
  "scan.nothing": "Select at least one check.",
  "scan.cancel": "Stop scan", "scan.stopping": "Stopping…", "scan.new": "New scan", "scan.again": "Scan again",
  "scan.waiting": "waiting", "scan.done": "done", "scan.running": "running", "scan.foundsofar": "Hosts found so far",

  "result.summary": "Summary", "result.findings": "Findings", "result.hosts": "Hosts", "result.records": "Records", "result.network": "Network",
  "result.export": "Export", "result.export.html": "HTML report", "result.export.json": "JSON", "result.export.csv": "CSV", "result.exported": "Saved to {path}", "result.export.title": "Save report",
  "result.meta": "{date} · {time} · {n} queries",
  "result.cancelled": "The scan was stopped. The results are incomplete.",
  "result.error1": "1 check could not be completed", "result.errors": "{n} checks could not be completed", "result.failed": "The scan failed.",
  "result.attention": "Needs attention", "result.nofindings": "No problems found in the completed checks.",
  "result.back": "Back to history", "result.showall": "Show all findings",

  "sev.CRITICAL": "Critical", "sev.HIGH": "High", "sev.MEDIUM": "Medium", "sev.LOW": "Low", "sev.INFO": "Info",
  "finding.fix": "How to fix", "finding.evidence": "Evidence", "finding.confirmed": "Confirmed", "finding.confirmed.d": "DNS-SCAN reproduced this problem directly.", "finding.none": "No findings with these filters.",
  "cat.DNSSEC": "DNSSEC", "cat.Email": "E-mail", "cat.Certificates": "Certificates", "cat.Nameservers": "Nameservers", "cat.Zone": "Zone", "cat.all": "All",

  "dnssec.title": "DNSSEC chain of trust", "dnssec.secure": "Valid", "dnssec.insecure": "Not signed", "dnssec.bogus": "Broken", "dnssec.indeterminate": "Unknown", "dnssec.root": "Root zone", "dnssec.keys": "Keys {tags}", "dnssec.expires": "Signatures valid until {date}",

  "hosts.filter": "Filter hosts and addresses", "hosts.host": "Host", "hosts.address": "Addresses", "hosts.source": "Source", "hosts.alias": "Alias of", "hosts.dangling": "Target does not exist",
  "hosts.none": "No hosts found.", "hosts.checked": "{n} names checked", "hosts.wildcard": "Wildcard DNS is active at *.{base}. {n} matching names are hidden.", "hosts.more": "Show {n} more", "hosts.sourcefail": "{name} did not answer: {error}", "hosts.unconfirmed": "Not confirmed by a second query",
  "source.wordlist": "wordlist",

  "records.name": "Name", "records.type": "Type", "records.ttl": "TTL", "records.value": "Value", "records.empty": "No records: {types}", "records.none": "No records found.", "copy": "Copy", "copied": "Copied",

  "net.addresses": "Addresses", "net.network": "Network", "net.prefix": "Prefix", "net.ptr": "Reverse DNS", "net.usedby": "Used by", "net.unconfirmed": "The name does not point back to this address", "net.source": "Source: {source}, {date}",
  "net.nameservers": "Nameservers", "net.latency": "Latency", "net.serial": "SOA serial", "net.notauth": "Not authoritative",
  "net.families": "IPv4 and IPv6", "net.role.web": "Web", "net.role.nameservers": "Nameservers", "net.role.mail": "Mail", "net.no6": "no IPv6", "net.no4": "no IPv4", "net.none": "none",
  "net.compare": "Resolver comparison", "net.same": "Same answer", "net.differ": "Answers differ", "net.norecords": "no records",
  "net.registration": "Registration", "net.registrar": "Registrar", "net.created": "Created", "net.updated": "Updated", "net.expires": "Expires", "net.status": "Status",

  "lookup.title": "Look up DNS records", "lookup.go": "Look up", "lookup.types": "Record types", "lookup.compare": "Compare resolvers", "lookup.compare.d": "Asks every configured resolver and shows differences.",
  "lookup.empty": "Enter a name to query it through your resolvers. Lookups are not stored.", "lookup.default": "Common types",

  "history.title": "History", "history.filter": "Filter by domain", "history.date": "Date", "history.findings": "Findings", "history.empty": "Scans you run are stored here.", "history.nomatch": "No scan matches this filter.", "history.delete": "Delete", "history.deleteq": "Delete this scan?", "history.yes": "Delete", "history.no": "Keep",
  "history.monitor": "monitoring", "status.completed": "Completed", "status.cancelled": "Stopped", "status.failed": "Failed",

  "mon.title": "Monitoring", "mon.lead": "Domains are checked while this application or “dns-scan monitor run” is running.", "mon.add": "Add monitor", "mon.every": "Check every",
  "mon.i.15": "15 minutes", "mon.i.60": "hour", "mon.i.360": "6 hours", "mon.i.1440": "day", "mon.i.10080": "week", "mon.hosts": "Also track subdomains", "mon.webhook": "Webhook (optional)", "mon.webhook.ph": "https://…", "mon.webhook.d": "Receives detected changes as JSON.",
  "mon.empty": "No domains are monitored yet.", "mon.last": "Last check", "mon.next": "Next check", "mon.never": "running for the first time", "mon.run": "Check now", "mon.remove": "Remove", "mon.running": "Checking…",
  "mon.changes": "Detected changes", "mon.nochanges": "No changes detected yet. The first check sets the baseline.", "mon.added": "added", "mon.removed": "removed", "mon.HOST": "Host", "mon.cancel": "Cancel", "mon.interval": "every {v}",

  "res.title": "Resolvers", "res.lead": "Queries are spread over these resolvers. If one fails, the next one is used.", "res.test": "Test resolvers", "res.testing": "Testing…", "res.add": "Add resolver", "res.addbtn": "Add", "res.ph": "1.1.1.1, tls://9.9.9.9 or https://dns.google/dns-query", "res.remove": "Remove", "res.latency": "Latency", "res.answered": "Answered", "res.dnssec": "DNSSEC", "res.transport": "Transport", "res.yes": "validates", "res.no": "no", "res.system": "Use the resolvers of this computer as well", "res.fromsystem": "system", "res.name": "Resolver", "res.range": "{min}–{max} ms, average {avg} ms",

  "set.title": "Settings", "set.save": "Save", "set.saved": "Settings saved", "set.discard": "Discard changes", "set.unsaved": "You have unsaved changes.",
  "set.app": "Appearance", "set.lang": "Language", "set.lang.auto": "System language", "set.theme": "Theme", "set.theme.system": "System", "set.theme.light": "Light", "set.theme.dark": "Dark",
  "set.dns": "DNS queries", "set.transport": "Default transport", "set.transport.d": "For resolvers entered without a scheme.", "set.timeout": "Timeout", "set.timeout.d": "Of one attempt, for example 3s or 500ms.", "set.retries": "Retries", "set.v4": "Use IPv4 to reach servers", "set.v6": "Use IPv6 to reach servers",
  "set.limits": "Load limits", "set.concurrency": "Queries in flight", "set.rate": "Queries per second to one server", "set.global": "Queries per second in total", "set.zero": "0 removes the limit.",
  "set.discovery": "Discovery and audit", "set.wildcard": "Detect wildcard DNS", "set.validate": "Confirm hosts with a second query", "set.dnssec": "Validate DNSSEC", "set.wordlist": "Default wordlist",
  "set.scope": "Authorized domains", "set.scope.d": "One domain per line. Scans of these domains and their subdomains do not ask for confirmation.",
  "set.files": "Files", "set.config": "Configuration", "set.db": "Database", "set.version": "Version {v}",

  "err.config": "The configuration file is invalid, so the default settings are in use. Saving the settings replaces the file.", "err.store": "The database cannot be opened. Scans are not stored and monitoring is off.", "err.generic": "Something went wrong", "dismiss": "Dismiss", "loading": "Loading…",
};

export type Key = keyof typeof en;

const tr: Record<Key, string> = {
  "nav.scan": "Tarama", "nav.lookup": "Sorgu", "nav.history": "Geçmiş", "nav.monitor": "İzleme", "nav.resolvers": "Çözümleyiciler", "nav.settings": "Ayarlar",
  "nav.running": "Tarama sürüyor",

  "scan.title": "Alan adı tara", "scan.placeholder": "ornek.com", "scan.start": "Taramayı başlat", "scan.domain": "Alan adı",
  "scan.what": "Neler denetlensin",
  "scan.records": "DNS kayıtları", "scan.records.d": "Adres, e-posta, ad sunucusu, TXT ve diğerleri",
  "scan.discovery": "Alt alan adları", "scan.discovery.d": "Alan adının altındaki sunucuları bulur",
  "scan.audit": "Güvenlik denetimi", "scan.audit.d": "DNSSEC, SPF, DKIM, DMARC, CAA, ad sunucuları",
  "scan.intelligence": "Ağ", "scan.intelligence.d": "ASN, prefix, gecikme, alan adı kaydı",
  "scan.options": "Seçenekler",
  "scan.passive": "Sertifika günlüklerinde ara", "scan.passive.d": "Alan adını crt.sh ve Cert Spotter'a gönderir.",
  "scan.depth": "Bulunan sunucuların altında ara", "scan.depth.0": "Hayır", "scan.depth.1": "1 düzey", "scan.depth.n": "{n} düzey", "scan.depth.d": "Her düzeyde kelime listesinin tamamı her sunucu için yeniden denenir.",
  "scan.wordlist": "Kelime listesi", "scan.wordlist.default": "Yerleşik liste", "scan.wordlist.pick": "Dosya seç…", "scan.wordlist.reset": "Yerleşik listeyi kullan",
  "scan.axfr": "Bölge aktarımını dene", "scan.axfr.d": "Her ad sunucusundan alanın tamamını ister.",
  "scan.selectors": "Ek DKIM seçicileri", "scan.selectors.ph": "selector1, mail2026",
  "scan.rdap": "Alan adı kaydını sorgula", "scan.rdap.d": "Alan adını rdap.org'a ve ilgili kayıt otoritesine gönderir.",
  "scan.authorize": "Bu alan adı bana ait veya denetleme yetkim var",
  "scan.authorize.d": "Alt alan adı araması ve denetim, altyapıya etkin sorgular gönderir.",
  "scan.authorized": "{domain} yetkili alan adları listenizde.",
  "scan.remember": "Bu alan adı ve alt alan adları için hatırla",
  "scan.recent": "Son taramalar", "scan.all": "Tüm taramalar",
  "scan.nothing": "En az bir denetim seçin.",
  "scan.cancel": "Taramayı durdur", "scan.stopping": "Durduruluyor…", "scan.new": "Yeni tarama", "scan.again": "Yeniden tara",
  "scan.waiting": "bekliyor", "scan.done": "bitti", "scan.running": "sürüyor", "scan.foundsofar": "Şu ana kadar bulunan sunucular",

  "result.summary": "Özet", "result.findings": "Bulgular", "result.hosts": "Sunucular", "result.records": "Kayıtlar", "result.network": "Ağ",
  "result.export": "Dışa aktar", "result.export.html": "HTML raporu", "result.export.json": "JSON", "result.export.csv": "CSV", "result.exported": "{path} konumuna kaydedildi", "result.export.title": "Raporu kaydet",
  "result.meta": "{date} · {time} · {n} sorgu",
  "result.cancelled": "Tarama durduruldu. Sonuçlar eksik.",
  "result.error1": "1 denetim tamamlanamadı", "result.errors": "{n} denetim tamamlanamadı", "result.failed": "Tarama başarısız oldu.",
  "result.attention": "İlgilenilmesi gerekenler", "result.nofindings": "Tamamlanan denetimlerde sorun bulunmadı.",
  "result.back": "Geçmişe dön", "result.showall": "Tüm bulguları göster",

  "sev.CRITICAL": "Kritik", "sev.HIGH": "Yüksek", "sev.MEDIUM": "Orta", "sev.LOW": "Düşük", "sev.INFO": "Bilgi",
  "finding.fix": "Nasıl düzeltilir", "finding.evidence": "Kanıt", "finding.confirmed": "Doğrulandı", "finding.confirmed.d": "DNS-SCAN bu sorunu doğrudan gözlemledi.", "finding.none": "Bu filtrelerle bulgu yok.",
  "cat.DNSSEC": "DNSSEC", "cat.Email": "E-posta", "cat.Certificates": "Sertifikalar", "cat.Nameservers": "Ad sunucuları", "cat.Zone": "Alan içeriği", "cat.all": "Tümü",

  "dnssec.title": "DNSSEC güven zinciri", "dnssec.secure": "Geçerli", "dnssec.insecure": "İmzasız", "dnssec.bogus": "Kırık", "dnssec.indeterminate": "Bilinmiyor", "dnssec.root": "Kök bölge", "dnssec.keys": "Anahtarlar {tags}", "dnssec.expires": "İmzalar {date} tarihine kadar geçerli",

  "hosts.filter": "Sunucu ve adres filtrele", "hosts.host": "Sunucu", "hosts.address": "Adresler", "hosts.source": "Kaynak", "hosts.alias": "Takma adı olduğu ad", "hosts.dangling": "Hedef mevcut değil",
  "hosts.none": "Sunucu bulunamadı.", "hosts.checked": "{n} ad denendi", "hosts.wildcard": "*.{base} için joker DNS etkin. Eşleşen {n} ad gizlendi.", "hosts.more": "{n} tane daha göster", "hosts.sourcefail": "{name} yanıt vermedi: {error}", "hosts.unconfirmed": "İkinci sorguyla doğrulanamadı",
  "source.wordlist": "kelime listesi",

  "records.name": "Ad", "records.type": "Tür", "records.ttl": "TTL", "records.value": "Değer", "records.empty": "Kayıt yok: {types}", "records.none": "Kayıt bulunamadı.", "copy": "Kopyala", "copied": "Kopyalandı",

  "net.addresses": "Adresler", "net.network": "Ağ", "net.prefix": "Prefix", "net.ptr": "Ters DNS", "net.usedby": "Kullanan", "net.unconfirmed": "Ad, bu adrese geri işaret etmiyor", "net.source": "Kaynak: {source}, {date}",
  "net.nameservers": "Ad sunucuları", "net.latency": "Gecikme", "net.serial": "SOA seri no", "net.notauth": "Yetkili değil",
  "net.families": "IPv4 ve IPv6", "net.role.web": "Web", "net.role.nameservers": "Ad sunucuları", "net.role.mail": "E-posta", "net.no6": "IPv6 yok", "net.no4": "IPv4 yok", "net.none": "yok",
  "net.compare": "Çözümleyici karşılaştırması", "net.same": "Yanıtlar aynı", "net.differ": "Yanıtlar farklı", "net.norecords": "kayıt yok",
  "net.registration": "Alan adı kaydı", "net.registrar": "Kayıt firması", "net.created": "Oluşturulma", "net.updated": "Güncelleme", "net.expires": "Bitiş", "net.status": "Durum",

  "lookup.title": "DNS kaydı sorgula", "lookup.go": "Sorgula", "lookup.types": "Kayıt türleri", "lookup.compare": "Çözümleyicileri karşılaştır", "lookup.compare.d": "Ayarlı tüm çözümleyicilere sorar ve farkları gösterir.",
  "lookup.empty": "Çözümleyicileriniz üzerinden sorgulamak için bir ad girin. Sorgular kaydedilmez.", "lookup.default": "Yaygın türler",

  "history.title": "Geçmiş", "history.filter": "Alan adına göre filtrele", "history.date": "Tarih", "history.findings": "Bulgular", "history.empty": "Yaptığınız taramalar burada saklanır.", "history.nomatch": "Bu filtreyle eşleşen tarama yok.", "history.delete": "Sil", "history.deleteq": "Bu tarama silinsin mi?", "history.yes": "Sil", "history.no": "Vazgeç",
  "history.monitor": "izleme", "status.completed": "Tamamlandı", "status.cancelled": "Durduruldu", "status.failed": "Başarısız",

  "mon.title": "İzleme", "mon.lead": "Alan adları, bu uygulama veya “dns-scan monitor run” çalıştığı sürece denetlenir.", "mon.add": "İzleme ekle", "mon.every": "Denetim sıklığı",
  "mon.i.15": "15 dakika", "mon.i.60": "1 saat", "mon.i.360": "6 saat", "mon.i.1440": "1 gün", "mon.i.10080": "1 hafta", "mon.hosts": "Alt alan adlarını da izle", "mon.webhook": "Webhook (isteğe bağlı)", "mon.webhook.ph": "https://…", "mon.webhook.d": "Saptanan değişiklikleri JSON olarak alır.",
  "mon.empty": "Henüz izlenen alan adı yok.", "mon.last": "Son denetim", "mon.next": "Sonraki denetim", "mon.never": "ilk kez çalışıyor", "mon.run": "Şimdi denetle", "mon.remove": "Kaldır", "mon.running": "Denetleniyor…",
  "mon.changes": "Saptanan değişiklikler", "mon.nochanges": "Henüz değişiklik saptanmadı. İlk denetim karşılaştırma temelini oluşturur.", "mon.added": "eklendi", "mon.removed": "kaldırıldı", "mon.HOST": "Sunucu", "mon.cancel": "Vazgeç", "mon.interval": "{v} aralıkla",

  "res.title": "Çözümleyiciler", "res.lead": "Sorgular bu çözümleyicilere dağıtılır. Biri yanıt vermezse sıradaki kullanılır.", "res.test": "Çözümleyicileri test et", "res.testing": "Test ediliyor…", "res.add": "Çözümleyici ekle", "res.addbtn": "Ekle", "res.ph": "1.1.1.1, tls://9.9.9.9 veya https://dns.google/dns-query", "res.remove": "Kaldır", "res.latency": "Gecikme", "res.answered": "Yanıtlanan", "res.dnssec": "DNSSEC", "res.transport": "Aktarım", "res.yes": "doğruluyor", "res.no": "hayır", "res.system": "Bu bilgisayarın çözümleyicilerini de kullan", "res.fromsystem": "sistem", "res.name": "Çözümleyici", "res.range": "{min}–{max} ms, ortalama {avg} ms",

  "set.title": "Ayarlar", "set.save": "Kaydet", "set.saved": "Ayarlar kaydedildi", "set.discard": "Değişiklikleri geri al", "set.unsaved": "Kaydedilmemiş değişiklikler var.",
  "set.app": "Görünüm", "set.lang": "Dil", "set.lang.auto": "Sistem dili", "set.theme": "Tema", "set.theme.system": "Sistem", "set.theme.light": "Açık", "set.theme.dark": "Koyu",
  "set.dns": "DNS sorguları", "set.transport": "Varsayılan aktarım", "set.transport.d": "Şema belirtilmeden girilen çözümleyiciler için.", "set.timeout": "Zaman aşımı", "set.timeout.d": "Tek deneme için; örneğin 3s veya 500ms.", "set.retries": "Yeniden deneme", "set.v4": "Sunuculara IPv4 ile ulaş", "set.v6": "Sunuculara IPv6 ile ulaş",
  "set.limits": "Yük sınırları", "set.concurrency": "Eşzamanlı sorgu", "set.rate": "Tek sunucuya saniyede sorgu", "set.global": "Toplamda saniyede sorgu", "set.zero": "0, sınırı kaldırır.",
  "set.discovery": "Keşif ve denetim", "set.wildcard": "Joker DNS'i algıla", "set.validate": "Sunucuları ikinci sorguyla doğrula", "set.dnssec": "DNSSEC'i doğrula", "set.wordlist": "Varsayılan kelime listesi",
  "set.scope": "Yetkili alan adları", "set.scope.d": "Her satıra bir alan adı. Bunların ve alt alan adlarının taramasında onay istenmez.",
  "set.files": "Dosyalar", "set.config": "Yapılandırma", "set.db": "Veritabanı", "set.version": "Sürüm {v}",

  "err.config": "Yapılandırma dosyası geçersiz; varsayılan ayarlar kullanılıyor. Ayarları kaydederseniz dosyanın yerine yenisi yazılır.", "err.store": "Veritabanı açılamıyor. Taramalar saklanmıyor ve izleme kapalı.", "err.generic": "Bir sorun oluştu", "dismiss": "Kapat", "loading": "Yükleniyor…",
};

export type Lang = "en" | "tr";
export type T = (key: Key, vars?: Record<string, string | number>) => string;

export function resolveLang(setting: string): Lang {
  if (setting === "en" || setting === "tr") return setting;
  return navigator.language.toLowerCase().startsWith("tr") ? "tr" : "en";
}

export function translator(lang: Lang): T {
  const dict = lang === "tr" ? tr : en;
  return (key, vars) => {
    let s = dict[key] ?? key;
    for (const k in vars) s = s.replace(`{${k}}`, String(vars[k]));
    return s;
  };
}

export const LangContext = createContext<{ lang: Lang; t: T }>({ lang: "en", t: translator("en") });
export const useLang = () => useContext(LangContext);

export function formatDate(iso: string | undefined, lang: Lang, withTime = true): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return new Intl.DateTimeFormat(lang === "tr" ? "tr-TR" : "en-GB", withTime ? { dateStyle: "medium", timeStyle: "short" } : { dateStyle: "medium" }).format(d);
}

export function formatDuration(ms: number, lang: Lang): string {
  const n = (v: number, digits: number) => new Intl.NumberFormat(lang, { maximumFractionDigits: digits }).format(v);
  if (ms < 1000) return n(ms, 0) + " ms";
  if (ms < 60_000) return n(ms / 1000, 1) + (lang === "tr" ? " sn" : " s");
  const m = Math.floor(ms / 60_000), s = Math.round((ms % 60_000) / 1000);
  return lang === "tr" ? `${m} dk ${s} sn` : `${m} min ${s} s`;
}
