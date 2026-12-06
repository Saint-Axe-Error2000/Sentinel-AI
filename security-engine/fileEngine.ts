import path from "node:path";
import { FileInspectionResult, Language, SecurityFinding } from "../shared/types.js";

const ALLOWED_EXTENSIONS = new Set([".pdf", ".txt", ".png", ".jpg", ".jpeg", ".webp"]);
const DOUBLE_EXTENSION_RX = /\.(?:pdf|txt|jpg|png|doc|docx)\.(?:exe|bat|cmd|scr|js|vbs|ps1|hta|apk)$/i;
const URL_RX = /https?:\/\/[^\s<>"')\]]+/gi;

function detectMagicMime(buf: Buffer): string {
  if (buf.length >= 4 && buf.subarray(0, 4).toString("ascii") === "%PDF") return "application/pdf";
  if (buf.length >= 8 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) {
    return "image/png";
  }
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return "image/jpeg";
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return "image/webp";
  }
  // Heuristic check for UTF-8 plain text (no NUL bytes in sample)
  const sample = buf.subarray(0, Math.min(buf.length, 4096));
  const hasNull = sample.includes(0x00);
  if (!hasNull) return "text/plain";
  return "application/octet-stream";
}

function expectedMimeFromExtension(ext: string): string {
  switch (ext) {
    case ".pdf":
      return "application/pdf";
    case ".txt":
      return "text/plain";
    case ".png":
      return "image/png";
    case ".jpg":
    case ".jpeg":
      return "image/jpeg";
    case ".webp":
      return "image/webp";
    default:
      return "application/octet-stream";
  }
}

export function inspectUploadedFile(
  file: { originalname: string; mimetype: string; buffer: Buffer; size: number },
  lang: Language
): { inspection: FileInspectionResult; findings: SecurityFinding[]; extractedText: string } {
  const safeName = path.basename(file.originalname || "upload.bin");
  const ext = path.extname(safeName).toLowerCase();
  const detectedMime = detectMagicMime(file.buffer);
  const expectedByExt = expectedMimeFromExtension(ext);
  const normalizedDeclaredMime = (file.mimetype || "")
    .split(";")[0]
    .trim()
    .toLowerCase()
    .replace("image/jpg", "image/jpeg");

  const extensionMismatch =
    !ALLOWED_EXTENSIONS.has(ext) ||
    detectedMime !== expectedByExt ||
    (Boolean(normalizedDeclaredMime) &&
      normalizedDeclaredMime !== "application/octet-stream" &&
      normalizedDeclaredMime !== detectedMime);

  const suspiciousFilename = DOUBLE_EXTENSION_RX.test(safeName) || /urgent|invoice|facture|paiement|kyc/i.test(safeName);
  const metadataAnomalies: string[] = [];
  const extractedUrls = new Set<string>();
  let extractedText = "";

  if (detectedMime === "application/pdf") {
    // Safe passive byte-stream scan without executing PDF scripts or rendering active objects
    const ascii = file.buffer.toString("latin1");
    for (const m of ascii.matchAll(URL_RX)) {
      extractedUrls.add(m[0].replace(/[)>.,;]+$/, ""));
    }
    if (/\/JavaScript|\/JS\b/i.test(ascii)) {
      metadataAnomalies.push("PDF contains /JavaScript or /JS dictionary token (not executed).");
    }
    if (/\/OpenAction|\/AA\b/i.test(ascii)) {
      metadataAnomalies.push("PDF contains /OpenAction or /AA automatic action trigger.");
    }
    if (/\/Launch\b/i.test(ascii)) {
      metadataAnomalies.push("PDF contains /Launch action token.");
    }
  } else if (detectedMime === "text/plain") {
    extractedText = file.buffer.toString("utf8").slice(0, 20000);
    for (const m of extractedText.matchAll(URL_RX)) {
      extractedUrls.add(m[0].replace(/[)>.,;]+$/, ""));
    }
  }

  const findings: SecurityFinding[] = [];
  if (extensionMismatch) {
    findings.push({
      id: "file_mime_mismatch",
      dedupKey: "file_mime_mismatch",
      category: "file_anomaly",
      title: lang === "fr" ? "Incohérence entre extension et signature réelle du fichier" : "File extension vs magic-byte signature mismatch",
      description:
        lang === "fr"
          ? `Extension "${ext}" et type déclaré "${file.mimetype}" ne correspondent pas au format détecté "${detectedMime}".`
          : `Extension "${ext}" and declared MIME "${file.mimetype}" do not match detected signature "${detectedMime}".`,
      severityWeight: 24,
      confidence: "high",
      provenance: "confirmed_technical",
      evidence: [`Detected magic MIME: ${detectedMime}`, `Filename: ${safeName}`],
      module: "FileRiskAnalyzer",
    });
  }

  if (metadataAnomalies.length > 0) {
    findings.push({
      id: "file_pdf_active_content",
      dedupKey: "file_pdf_active_content",
      category: "file_anomaly",
      title: lang === "fr" ? "Balises d'actions actives détectées dans le PDF" : "Active action/script tokens detected in PDF structure",
      description:
        lang === "fr"
          ? "Le fichier PDF contient des objets d'exécution automatique ou de script potentiellement risqués."
          : "The PDF contains automatic action or script dictionary tokens requiring caution.",
      severityWeight: 20,
      confidence: "high",
      provenance: "confirmed_technical",
      evidence: metadataAnomalies,
      module: "FileRiskAnalyzer",
    });
  }

  const inspection: FileInspectionResult = {
    filename: safeName,
    declaredMime: file.mimetype,
    detectedMime,
    sizeBytes: file.size,
    extensionMismatch,
    suspiciousFilename,
    extractedUrls: Array.from(extractedUrls).slice(0, 15),
    extractedTextPreview: extractedText ? extractedText.slice(0, 500) : undefined,
    metadataAnomalies,
    disclaimer:
      lang === "fr"
        ? "L'inspection statique des métadonnées et signatures ne remplace pas une analyse antivirus ou un bac à sable (sandbox)."
        : "Static metadata and signature inspection is not equivalent to full antivirus scanning or malware sandboxing.",
  };

  return { inspection, findings, extractedText };
}