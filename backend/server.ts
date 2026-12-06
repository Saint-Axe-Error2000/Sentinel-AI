import "dotenv/config";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import multer from "multer";
import path from "node:path";
import { AnalyzeInputSchema, FollowUpRequestSchema } from "../shared/types.js";
import { DEMO_SCENARIOS } from "../shared/demos.js";
import { SentinelOrchestrator } from "../security-engine/orchestrator.js";
import { askGeminiFollowUp } from "../ai/geminiAdvisor.js";
import { JsonFileAnalysisStore } from "./storage.js";

const PORT = Number(process.env.PORT || 8080);
const MAX_UPLOAD_BYTES = Number(process.env.MAX_UPLOAD_BYTES || 5 * 1024 * 1024);
const DATA_FILE_PATH = process.env.DATA_FILE_PATH || "./data/sentinel-history.json";

const app = express();
const store = new JsonFileAnalysisStore(DATA_FILE_PATH);
const orchestrator = new SentinelOrchestrator();

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(
  cors({
    origin: process.env.CORS_ORIGIN ? process.env.CORS_ORIGIN.split(",") : true,
  })
);
app.use(express.json({ limit: "256kb" }));

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
});
app.use("/api", apiLimiter);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_BYTES, files: 1 },
});

app.get("/api/health", (_req, res) => {
  res.json({
    status: "ok",
    service: "sentinel-ai",
    persistenceMode: store.modeLabel,
    timestamp: new Date().toISOString(),
  });
});

app.get("/api/integrations", (_req, res) => {
  res.json({
    gemini: {
      configured: Boolean(process.env.GEMINI_API_KEY?.trim()),
      model: process.env.GEMINI_MODEL?.trim() || "gemini-3.5-flash",
    },
    googleSafeBrowsing: {
      configured: Boolean(process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim()),
    },
    virusTotal: {
      configured: Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()),
    },
    persistence: {
      mode: store.modeLabel,
      note: "File-backed JSON persistence suitable for local dev or single-instance evaluation; use managed DB for multi-replica production.",
    },
  });
});

app.get("/api/demos", (_req, res) => {
  res.json({ demos: DEMO_SCENARIOS });
});

app.post("/api/analyze", upload.single("file"), async (req, res) => {
  try {
    let rawBody = req.body;
    if (typeof req.body?.payload === "string") {
      try {
        rawBody = JSON.parse(req.body.payload);
      } catch {
        res.status(400).json({
          error: "INVALID_JSON_PAYLOAD",
          message: "Multipart payload field must be valid JSON.",
        });
        return;
      }
    }

    const parsed = AnalyzeInputSchema.safeParse(rawBody);
    if (!parsed.success) {
      res.status(400).json({
        error: "INVALID_INPUT",
        details: parsed.error.flatten(),
      });
      return;
    }

    const input = parsed.data;
    if (!input.text.trim() && !input.url.trim() && !req.file) {
      res.status(400).json({
        error: "EMPTY_SUBMISSION",
        message: "Provide text, a URL, or a supported file.",
      });
      return;
    }

    const report = await orchestrator.runAnalysis(
      input,
      req.file
        ? {
            originalname: req.file.originalname,
            mimetype: req.file.mimetype,
            buffer: req.file.buffer,
            size: req.file.size,
          }
        : undefined
    );

    await store.save(report);
    res.status(200).json({ report });
  } catch (err) {
    res.status(500).json({
      error: "ANALYSIS_FAILED",
      message: err instanceof Error ? err.message : "Unexpected analysis error",
    });
  }
});

app.post("/api/advisor/chat", async (req, res) => {
  const parsed = FollowUpRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "INVALID_REQUEST", details: parsed.error.flatten() });
    return;
  }

  const report = await store.getById(parsed.data.analysisId);
  if (!report) {
    res.status(404).json({ error: "REPORT_NOT_FOUND" });
    return;
  }

  const result = await askGeminiFollowUp(report, parsed.data.question, parsed.data.language);
  res.json(result);
});

app.get("/api/history", async (req, res) => {
  const severity = typeof req.query.severity === "string" ? req.query.severity : undefined;
  const q = typeof req.query.q === "string" ? req.query.q.toLowerCase().trim() : undefined;

  let items = await store.list();
  if (severity && severity !== "all") {
    items = items.filter((r) => r.risk.severity === severity);
  }
  if (q) {
    items = items.filter(
      (r) =>
        r.submission.textContent.toLowerCase().includes(q) ||
        (r.submission.submittedUrl?.toLowerCase().includes(q) ?? false) ||
        r.risk.classification.toLowerCase().includes(q)
    );
  }
  res.json({ items, persistenceMode: store.modeLabel });
});

app.get("/api/history/:id", async (req, res) => {
  const report = await store.getById(req.params.id);
  if (!report) {
    res.status(404).json({ error: "NOT_FOUND" });
    return;
  }
  res.json({ report });
});

app.delete("/api/history/:id", async (req, res) => {
  const deleted = await store.deleteById(req.params.id);
  if (!deleted) {
    res.status(404).json({ error: "NOT_FOUND" });
    return;
  }
  res.json({ deleted: true });
});

// Serve built frontend in production (Cloud Run single container)
if (process.env.NODE_ENV === "production") {
  const publicDir = path.resolve(process.cwd(), "dist/public");
  app.use(express.static(publicDir));
  app.get("*", (req, res) => {
    if (req.path.startsWith("/api/")) {
      res.status(404).json({ error: "API_ROUTE_NOT_FOUND" });
      return;
    }
    res.sendFile(path.join(publicDir, "index.html"));
  });
}

app.use((err: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  if (err instanceof multer.MulterError) {
    res.status(400).json({ error: "UPLOAD_ERROR", message: err.message });
    return;
  }
  res.status(500).json({ error: "INTERNAL_ERROR", message: "Server error" });
});

app.listen(PORT, () => {
  console.log(`SENTINEL AI backend listening on port ${PORT} (persistence=${store.modeLabel})`);
});