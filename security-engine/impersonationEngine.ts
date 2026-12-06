import { TRUSTED_ORGANIZATIONS } from "../shared/trustedRegistry.js";
import {
  ImpersonationResult,
  Language,
  SecurityFinding,
  UrlInspectionResult,
} from "../shared/types.js";

export function analyzeImpersonation(
  text: string,
  urlInspections: UrlInspectionResult[],
  lang: Language
): { result: ImpersonationResult; findings: SecurityFinding[] } {
  const lower = text.toLowerCase();
  const matchedOrgs = TRUSTED_ORGANIZATIONS.filter((org) =>
    org.aliases.some((alias) => lower.includes(alias.toLowerCase()))
  );

  // Neutral contextual mentions without links or coercive context must NOT auto-trigger impersonation.
  if (matchedOrgs.length === 0) {
    return {
      result: {
        claimedEntities: [],
        status: "none_detected",
        notes: [
          lang === "fr"
            ? "Aucune entité de référence connue identifiée dans le texte."
            : "No known reference organization detected in submitted content.",
        ],
      },
      findings: [],
    };
  }

  const primaryOrg = matchedOrgs[0];
  const validUrls = urlInspections.filter((u) => u.valid && !u.blockedReason);

  if (validUrls.length === 0) {
    return {
      result: {
        claimedEntities: matchedOrgs.map((o) => o.name),
        status: "unverified_claim",
        matchedBrand: primaryOrg.name,
        officialDomains: primaryOrg.officialDomains,
        notes: [
          lang === "fr"
            ? `Mention de "${primaryOrg.name}" détectée, mais sans domaine associé permettant de confirmer ou d'infirmer l'identité.`
            : `Reference to "${primaryOrg.name}" detected, but no accompanying domain is present to verify or refute identity.`,
        ],
      },
      findings: [],
    };
  }

  const allMatchOfficial = validUrls.every((u) =>
    primaryOrg.officialDomains.some(
      (official) => u.hostname === official || u.hostname?.endsWith(`.${official}`)
    )
  );

  if (allMatchOfficial) {
    return {
      result: {
        claimedEntities: matchedOrgs.map((o) => o.name),
        status: "verified_official_reference",
        matchedBrand: primaryOrg.name,
        officialDomains: primaryOrg.officialDomains,
        notes: [
          lang === "fr"
            ? `Le domaine correspond au domaine officiel enregistré pour ${primaryOrg.name}.`
            : `Domain matches registered official domain(s) for ${primaryOrg.name}.`,
        ],
      },
      findings: [],
    };
  }

  const foreignHosts = validUrls.map((u) => u.hostname).filter(Boolean).join(", ");
  return {
    result: {
      claimedEntities: matchedOrgs.map((o) => o.name),
      status: "potential_mismatch",
      matchedBrand: primaryOrg.name,
      officialDomains: primaryOrg.officialDomains,
      notes: [
        lang === "fr"
          ? `Le message mentionne "${primaryOrg.name}" mais dirige vers un domaine non officiel (${foreignHosts}).`
          : `Message references "${primaryOrg.name}" while pointing to an unofficial domain (${foreignHosts}).`,
      ],
    },
    findings: [
      {
        id: "impersonation_domain_mismatch",
        dedupKey: `impersonation_${primaryOrg.id}`,
        category: "impersonation",
        title:
          lang === "fr"
            ? `Incohérence d'identité potentielle (${primaryOrg.name})`
            : `Potential identity mismatch (${primaryOrg.name})`,
        description:
          lang === "fr"
            ? `Référence à ${primaryOrg.name} accompagnée d'un lien hors des domaines officiels (${primaryOrg.officialDomains.join(", ")}).`
            : `References ${primaryOrg.name} alongside a link outside official domains (${primaryOrg.officialDomains.join(", ")}).`,
        severityWeight: 22,
        confidence: "high",
        provenance: "confirmed_technical",
        evidence: [
          `Referenced entity: ${primaryOrg.name}`,
          `Observed external host(s): ${foreignHosts}`,
          `Official reference domain(s): ${primaryOrg.officialDomains.join(", ")}`,
        ],
        module: "ImpersonationEngine",
      },
    ],
  };
}