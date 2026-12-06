import fs from "node:fs/promises";
import path from "node:path";
import { AnalysisReport } from "../shared/types.js";

export interface AnalysisStore {
  readonly modeLabel: string;
  list(): Promise<AnalysisReport[]>;
  getById(id: string): Promise<AnalysisReport | undefined>;
  save(report: AnalysisReport): Promise<void>;
  deleteById(id: string): Promise<boolean>;
}

export class JsonFileAnalysisStore implements AnalysisStore {
  public readonly modeLabel = "json_file_dev_persistence";
  private readonly filePath: string;
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(filePath: string) {
    this.filePath = path.resolve(filePath);
  }

  private async readAll(): Promise<AnalysisReport[]> {
    try {
      const raw = await fs.readFile(this.filePath, "utf8");
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? (parsed as AnalysisReport[]) : [];
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw err;
    }
  }

  private async writeAll(items: AnalysisReport[]): Promise<void> {
    await fs.mkdir(path.dirname(this.filePath), { recursive: true });
    const tmp = `${this.filePath}.tmp`;
    await fs.writeFile(tmp, JSON.stringify(items, null, 2), "utf8");
    await fs.rename(tmp, this.filePath);
  }

  async list(): Promise<AnalysisReport[]> {
    const items = await this.readAll();
    return items.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  async getById(id: string): Promise<AnalysisReport | undefined> {
    const items = await this.readAll();
    return items.find((r) => r.id === id);
  }

  async save(report: AnalysisReport): Promise<void> {
    this.writeQueue = this.writeQueue.then(async () => {
      const items = await this.readAll();
      items.unshift(report);
      await this.writeAll(items.slice(0, 500));
    });
    return this.writeQueue;
  }

  async deleteById(id: string): Promise<boolean> {
    let deleted = false;
    this.writeQueue = this.writeQueue.then(async () => {
      const items = await this.readAll();
      const filtered = items.filter((r) => r.id !== id);
      deleted = filtered.length !== items.length;
      if (deleted) await this.writeAll(filtered);
    });
    await this.writeQueue;
    return deleted;
  }
}