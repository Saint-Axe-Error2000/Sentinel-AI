import { AnalyzeInput, NormalizedSubmission } from "../shared/types.js";

const URL_REGEX = /\bhttps?:\/\/[^\s<>"')]+/gi;
const DOMAIN_LIKE_REGEX = /\b(?:[a-z0-9-]+\.)+(?:com|cm|net|org|xyz|top|info|biz|online|site|club|io|co)\b/gi;
const PHONE_REGEX = /(?:\+?237[\s.-]?)?(?:6[5-9]\d|2[23]\d)[\s.-]?\d{2}[\s.-]?\d{2}[\s.-]?\d{2}\b/g;
const AMOUNT_REGEX = /\b\d{1,3}(?:[ .,\u00A0]\d{3})*(?:[.,]\d+)?\s?(?:fcfa|xaf|cfa|usd|\$|eur|€)\b/gi;

export function normalizeSubmission(
  input: AnalyzeInput,
  extraText = ""
): NormalizedSubmission {
  const combinedParts = [
    input.text?.trim() ?? "",
    extraText.trim(),
    input.incidentContext?.claimedSender ? `Sender: ${input.incidentContext.claimedSender}` : "",
    input.incidentContext?.requestedAction ? `Requested Action: ${input.incidentContext.requestedAction}` : "",
    input.incidentContext?.amountRequested ? `Amount: ${input.incidentContext.amountRequested}` : "",
  ].filter(Boolean);

  const textContent = combinedParts.join("\n").trim();

  const urlSet = new Set<string>();
  if (input.url?.trim()) {
    urlSet.add(input.url.trim());
  }

  for (const match of textContent.matchAll(URL_REGEX)) {
    urlSet.add(match[0].replace(/[.,;!?)]+$/, ""));
  }

  if (urlSet.size === 0) {
    for (const match of textContent.matchAll(DOMAIN_LIKE_REGEX)) {
      const candidate = match[0].toLowerCase();
      if (!candidate.includes("@")) {
        urlSet.add(`https://${candidate}`);
      }
    }
  }

  const phones = Array.from(new Set(Array.from(textContent.matchAll(PHONE_REGEX), (m) => m[0].trim())));
  const amounts = Array.from(new Set(Array.from(textContent.matchAll(AMOUNT_REGEX), (m) => m[0].trim())));

  return {
    submissionType: input.submissionType,
    language: input.language,
    textContent,
    submittedUrl: input.url?.trim() || undefined,
    extractedUrls: Array.from(urlSet).slice(0, 15),
    extractedPhones: phones.slice(0, 10),
    extractedAmounts: amounts.slice(0, 10),
    isDemoData: Boolean(input.isDemoData),
    demoScenarioId: input.demoScenarioId,
  };
}