import axios from "axios";

const BASE = "http://localhost:8001";

export const api = axios.create({ baseURL: BASE });

export interface Options {
  classes: string[];
  attack_classes: string[];
  proto_options: string[];
  service_options: string[];
  state_options: string[];
  feature_cols: string[];
  numerical_cols: string[];
  demo_templates: Record<string, number[]>;
  scenario_desc: Record<string, string>;
  num_meta: { label: string; step: number; help: string }[];
}

export interface PredictResult {
  predicted_class: string;
  confidence: number;
  probabilities: Record<string, number>;
  features?: number[];
}

export interface DemoResult extends PredictResult {
  true_class: string;
}

export interface BatchResult {
  total: number;
  attacks: number;
  counts: Record<string, number>;
  sample: Record<string, unknown>[];
  csv: string;
}

export interface MalwareResult {
  filename: string;
  hashes: { MD5: string; SHA1: string; SHA256: string; Size: number };
  strings: {
    total: number;
    urls: string[];
    ips: string[];
    registry: string[];
    functions: string[];
    sample: string[];
  };
  vt_report: {
    stats?: Record<string, number>;
    results?: Record<string, { category: string; result: string }>;
    source?: string;
    error?: string;
  } | null;
  risk: { score: number; verdict: string; color: string; reasons: string[] };
}

export async function getOptions(): Promise<Options> {
  const r = await api.get("/api/options");
  return r.data;
}

export async function predictManual(
  proto: string,
  service: string,
  state: string,
  numerical: number[]
): Promise<PredictResult> {
  const r = await api.post("/api/predict/manual", { proto, service, state, numerical });
  return r.data;
}

export async function demoFlow(attack_prob: number): Promise<DemoResult> {
  const r = await api.post("/api/demo", { attack_prob });
  return r.data;
}

export async function batchPredict(file: File): Promise<BatchResult> {
  const form = new FormData();
  form.append("file", file);
  const r = await api.post("/api/batch", form);
  return r.data;
}

export async function malwareAnalyze(file: File, vtKey: string): Promise<MalwareResult> {
  const form = new FormData();
  form.append("file", file);
  form.append("vt_key", vtKey);
  const r = await api.post("/api/malware/analyze", form);
  return r.data;
}

export function malwarePdfUrl(): string {
  return `${BASE}/api/malware/pdf`;
}
