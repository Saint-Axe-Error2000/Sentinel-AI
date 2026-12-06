import net from "node:net";
import { TRUSTED_ORGANIZATIONS, URL_SHORTENERS } from "../shared/trustedRegistry.js";
import {
  ExternalReputationCheck,
  Language,
  SecurityFinding,
  UrlInspectionResult,
} from "../shared/types.js";

const SUSPICIOUS_TLDS = new Set(["xyz", "top", "club", "online", "site", "icu", "gq", "tk", "ml", "cf", "work"]);
const SUSPICIOUS_PARAM_NAMES = new Set(["pin", "otp", "password", "passwd", "token", "session", "verify", "confirm"]);

function isPrivateOrReservedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split(".").map(Number);
    const [a, b] = parts;
    if (a === 10) return true; // RFC1918
    if (a === 127) return true; // Loopback
    if (a === 0) return true; // Current network
    if (a === 169 && b === 254) return true; // Link-local / Cloud metadata 169.254.169.254
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
    if (a === 192 && b === 168) return true; // RFC1918
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // Multicast / reserved
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === "::1" || lower === "::") return true;
    if (lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd")) return true;
    if (lower.startsWith("::ffff:127.") || lower.startsWith("::ffff:10.") || lower.startsWith("::ffff:169.254.")) {
      return true;
    }
    return false;
  }
  return false;
}

export function isUnsafeTargetHostname(hostname: string): string | undefined {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    lower === "localhost" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".local") ||
    lower.endsWith(".internal") ||
    lower === "metadata.google.internal"
  ) {
    return "Blocked internal/localhost/metadata hostname (SSRF protection)";
  }
  if (net.isIP(lower) && isPrivateOrReservedIp(lower)) {
    return "Blocked private, loopback, link-local, or metadata IP range (SSRF protection)";
  }
  return undefined;
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function extractBaseDomain(hostname: string): string {
  const parts = hostname.split(".").filter(Boolean);
  if (parts.length <= 2) return hostname;
  return parts.slice(-2).join(".");
}

function detectLookalike(hostname: string): UrlInspectionResult["lookalikeTarget"] | undefined {
  const lower = hostname.toLowerCase();
  const baseDomain = extractBaseDomain(lower);

  for (const org of TRUSTED_ORGANIZATIONS) {
    if (org.officialDomains.some((d) => lower === d || lower.endsWith(`.${d}`))) {
      return undefined; // Official match
    }
    for (const official of org.officialDomains) {
      const officialLabel = official.split(".")[0];
      const hostLabel = baseDomain.split(".")[0];

      // Brand token embedded in unofficial domain (e.g., orange-cm-verify-pay.xyz, mtn-momo-promo-bonus.top)
      if (officialLabel.length >= 3 && lower.includes(officialLabel)) {
        return { brand: org.name, officialDomain: official, distance: 0 };
      }

      // Typosquatting distance on primary label
      const dist = levenshtein(hostLabel, officialLabel);
      if (officialLabel.length >= 4 && dist > 0 && dist <= 2) {
        return { brand: org.name, officialDomain: official, distance: dist };
      }
    }

    for (const alias of org.aliases) {
      const compactAlias = alias.replace(/[^a-z0-9]/g, "");
      const compactHost = lower.replace(/[^a-z0-9]/g, "");
      if (compactAlias.length >= 6 && compactHost.includes(compactAlias)) {
        return { brand: org.name, officialDomain: org.officialDomains[0], distance: 0 };
      }
    }
  }
  return undefined;
}

async function checkGoogleSafeBrowsing(url: string): Promise<ExternalReputationCheck> {
  const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim();
  if (!apiKey) {
    return {
      provider: "google_safe_browsing",
      status: "not_configured",
      detail: "GOOGLE_SAFE_BROWSING_API_KEY not configured; no live lookup performed.",
    };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const resp = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          client: { clientId: "sentinel-ai", clientVersion: "0.1.0" },
          threatInfo: {
            threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            platformTypes: ["ANY_PLATFORM"],
            threatEntryTypes: ["URL"],
            threatEntries: [{ url }],
          },
        }),
      }
    );
    clearTimeout(timer);

    if (!resp.ok) {
      return {
        provider: "google_safe_browsing",
        status: "error",
        detail: `Safe Browsing HTTP ${resp.status}`,
      };
    }

    const data = (await resp.json()) as { matches?: Array<{ threatType: string }> };
    if (data.matches && data.matches.length > 0) {
      return {
        provider: "google_safe_browsing",
        status: "ok_flagged",
        detail: `Flagged threats: ${data.matches.map((m) => m.threatType).join(", ")}`,
        checkedAt: new Date().toISOString(),
      };
    }

    return {
      provider: "google_safe_browsing",
      status: "ok_clean",
      detail: "No matches reported by Google Safe Browsing.",
      checkedAt: new Date().toISOString(),
    };
  } catch (err) {
    return {
      provider: "google_safe_browsing",
      status: "error",
      detail: `Safe Browsing lookup failed: ${err instanceof Error ? err.message : "unknown error"}`,
    };
  }
}

async function checkVirusTotal(url: string): Promise<ExternalReputationCheck> {
  const apiKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (!apiKey) {
    return {
      provider: "virustotal",
      status: "not_configured",
      detail: "VIRUSTOTAL_API_KEY not configured; no live lookup performed.",
    };
  }

  try {
    const urlId = Buffer.from(url).toString("base64url");
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const resp = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
      headers: { "x-apikey": apiKey },
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (resp.status === 404) {
      return {
        provider: "virustotal",
        status: "ok_clean",
        detail: "URL not previously indexed in VirusTotal cache (no passive submission performed).",
        checkedAt: new Date().toISOString(),
      };
    }
    if (!resp.ok) {
      return {
        provider: "virustotal",
        status: "error",
        detail: `VirusTotal HTTP ${resp.status}`,
      };
    }

    const json = (await resp.json()) as {
      data?: { attributes?: { last_analysis_stats?: { malicious?: number; suspicious?: number } } };
    };
    const stats = json.data?.attributes?.last_analysis_stats;
    const malicious = stats?.malicious ?? 0;
    const suspicious = stats?.suspicious ?? 0;

    if (malicious > 0 || suspicious > 0) {
      return {
        provider: "virustotal",
        status: "ok_flagged",
        detail: `VirusTotal stats: ${malicious} malicious, ${suspicious} suspicious.`,
        checkedAt: new Date().toISOString(),
      };
    }

    return {
      provider: "virustotal",
      status: "ok_clean",
      detail: "0 malicious/suspicious detections in VirusTotal.",
      checkedAt: new Date().toISOString(),
    };
  } catch (err) {
    return {
      provider: "virustotal",
      status: "error",
      detail: `VirusTotal lookup failed: ${err instanceof Error ? err.message : "unknown error"}`,
    };
  }
}

export async function analyzeUrls(
  urls: string[],
  lang: Language,
  options: { allowExternalReputation?: boolean } = {}
): Promise<{ inspections: UrlInspectionResult[]; findings: SecurityFinding[] }> {
  const inspections: UrlInspectionResult[] = [];
  const findings: SecurityFinding[] = [];

  for (const raw of urls) {
    let parsed: URL;
    try {
      const candidate = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
      parsed = new URL(candidate);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error("Unsupported protocol");
      }
    } catch {
      inspections.push({
        originalUrl: raw,
        normalizedUrl: raw,
        valid: false,
        blockedReason: "Malformed or non-HTTP(S) URL",
        isIpAddress: false,
        isShortener: false,
        hasPunycode: false,
        hasEmbeddedCredentials: false,
        subdomainDepth: 0,
        suspiciousParams: [],
        externalChecks: [],
      });
      continue;
    }

    const hostname = parsed.hostname.toLowerCase();
    const blockedReason = isUnsafeTargetHostname(hostname);
    const domain = extractBaseDomain(hostname);
    const tld = hostname.split(".").pop() ?? "";
    const isIpAddress = net.isIP(hostname.replace(/^\[|\]$/g, "")) !== 0;
    const isShortener = URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(domain);
    const hasPunycode = hostname.includes("xn--");
    const hasEmbeddedCredentials = Boolean(parsed.username || parsed.password);
    const subdomainDepth = Math.max(0, hostname.split(".").length - 2);
    const suspiciousParams = Array.from(parsed.searchParams.keys()).filter((k) =>
      SUSPICIOUS_PARAM_NAMES.has(k.toLowerCase())
    );
    const lookalikeTarget = detectLookalike(hostname);

    const externalChecks: ExternalReputationCheck[] = blockedReason
      ? [
          {
            provider: "google_safe_browsing",
            status: "skipped_unsafe_url",
            detail: blockedReason,
          },
        ]
      : options.allowExternalReputation !== false
      ? await Promise.all([
          checkGoogleSafeBrowsing(parsed.toString()),
          checkVirusTotal(parsed.toString()),
        ])
      : [];

    const inspection: UrlInspectionResult = {
      originalUrl: raw,
      normalizedUrl: parsed.toString(),
      valid: true,
      blockedReason,
      hostname,
      domain,
      tld,
      port: parsed.port || undefined,
      isIpAddress,
      isShortener,
      hasPunycode,
      hasEmbeddedCredentials,
      subdomainDepth,
      suspiciousParams,
      lookalikeTarget,
      externalChecks,
    };
    inspections.push(inspection);

    if (blockedReason) {
      findings.push({
        id: `url_ssrf_${findings.length + 1}`,
        dedupKey: `ssrf_${hostname}`,
        category: "url_phishing",
        title: lang === "fr" ? "Adresse réseau interne / restreinte bloquée" : "Internal / restricted network URL blocked",
        description: blockedReason,
        severityWeight: 20,
        confidence: "high",
        provenance: "confirmed_technical",
        evidence: [`URL host: ${hostname}`],
        module: "UrlPhishingEngine",
      });
      continue;
    }

    if (lookalikeTarget) {
      findings.push({
        id: `url_lookalike_${findings.length + 1}`,
        dedupKey: `lookalike_${domain}`,
        category: "url_phishing",
        title:
          lang === "fr"
            ? `Domaine sosie / trompeur imitant ${lookalikeTarget.brand}`
            : `Lookalike / deceptive domain imitating ${lookalikeTarget.brand}`,
        description:
          lang === "fr"
            ? `Le domaine "${hostname}" ressemble à "${lookalikeTarget.officialDomain}" mais ne correspond pas au domaine officiel enregistré.`
            : `Domain "${hostname}" resembles "${lookalikeTarget.officialDomain}" without matching the registered official domain.`,
        severityWeight: 26,
        confidence: "high",
        provenance: "confirmed_technical",
        evidence: [
          `Observed host: ${hostname}`,
          `Trusted reference: ${lookalikeTarget.officialDomain}`,
        ],
        module: "UrlPhishingEngine",
      });
    }

    if (isIpAddress) {
      findings.push({
        id: `url_ip_${findings.length + 1}`,
        dedupKey: `ip_url_${hostname}`,
        category: "url_phishing",
        title: lang === "fr" ? "URL basée sur une adresse IP brute" : "Raw IP-address URL",
        description:
          lang === "fr"
            ? "Les services légitimes utilisent rarement une adresse IP brute pour authentifier des utilisateurs."
            : "Legitimate services rarely use raw IP addresses for user-facing login or payments.",
        severityWeight: 18,
        confidence: "high",
        provenance: "confirmed_technical",
        evidence: [`IP host: ${hostname}`],
        module: "UrlPhishingEngine",
      });
    }

    if (hasPunycode) {
      findings.push({
        id: `url_punycode_${findings.length + 1}`,
        dedupKey: `punycode_${hostname}`,
        category: "url_phishing",
        title: lang === "fr" ? "Domaine internationalisé (Punycode / risque homographe)" : "Punycode / potential homograph domain",
        description:
          lang === "fr"
            ? "La présence de xn-- peut masquer une usurpation visuelle par caractères similaires."
            : "xn-- encoding can indicate an IDN homograph lookalike attack.",
        severityWeight: 16,
        confidence: "medium",
        provenance: "confirmed_technical",
        evidence: [`Punycode hostname: ${hostname}`],
        module: "UrlPhishingEngine",
      });
    }

    if (hasEmbeddedCredentials || parsed.protocol === "http:" || (parsed.port && parsed.port !== "443" && parsed.port !== "80")) {
      findings.push({
        id: `url_transport_${findings.length + 1}`,
        dedupKey: `url_transport_${hostname}`,
        category: "url_phishing",
        title: lang === "fr" ? "Anomalie de transport ou d'authentification URL" : "URL transport or credential-syntax anomaly",
        description:
          lang === "fr"
            ? "URL en HTTP non chiffré, port inhabituel ou identifiants intégrés (@)."
            : "Unencrypted HTTP, non-standard port, or embedded @ credential syntax detected.",
        severityWeight: 12,
        confidence: "high",
        provenance: "confirmed_technical",
        evidence: [`Normalized URL: ${parsed.toString()}`],
        module: "UrlPhishingEngine",
      });
    }

    if (SUSPICIOUS_TLDS.has(tld) || subdomainDepth >= 3 || isShortener || suspiciousParams.length > 0) {
      findings.push({
        id: `url_struct_${findings.length + 1}`,
        dedupKey: `url_struct_${hostname}`,
        category: "url_phishing",
        title: lang === "fr" ? "Structure URL à risque (TLD, raccourcisseur ou paramètres)" : "Suspicious URL structure (TLD, shortener, or parameters)",
        description:
          lang === "fr"
            ? "Combinaison d'extension fréquemment abusée, raccourcisseur d'URL ou paramètres de vérification."
            : "Features abused TLD, URL shortener obfuscation, deep subdomains, or sensitive query parameters.",
        severityWeight: 12,
        confidence: "medium",
        provenance: "observed_indicator",
        evidence: [
          `TLD: .${tld}`,
          `Subdomain depth: ${subdomainDepth}`,
          isShortener ? "URL shortener detected" : "",
          suspiciousParams.length ? `Suspicious query params: ${suspiciousParams.join(", ")}` : "",
        ].filter(Boolean),
        module: "UrlPhishingEngine",
      });
    }

    for (const check of externalChecks) {
      if (check.status === "ok_flagged") {
        findings.push({
          id: `url_intel_${findings.length + 1}`,
          dedupKey: `intel_${check.provider}_${hostname}`,
          category: "external_intel",
          title: `External Threat Intelligence Match (${check.provider})`,
          description: check.detail,
          severityWeight: 30,
          confidence: "high",
          provenance: "confirmed_technical",
          evidence: [`${check.provider}: ${check.detail}`],
          module: "UrlPhishingEngine",
        });
      }
    }
  }

  return { inspections, findings };
}