// Shapes returned by the Go API and written by the analysis engines.

export type SampleKind = 'file' | 'memory' | 'artifact';
export type SampleStatus = 'queued' | 'running' | 'done' | 'error';

export interface Me {
  username: string;
  mfa_enabled: boolean;
  mfa_pending: boolean;
  vt_enabled: boolean;
}

export interface Sample {
  sha256: string;
  filename: string;
  size: number;
  kind: SampleKind;
  md5: string | null;
  sha1: string | null;
  file_type: string | null;
  score: number | null;
  verdict: string | null;
  status: SampleStatus;
  error: string | null;
  created_at: number;
  started_at: number | null;
  finished_at: number | null;
}

export interface Limits {
  max_upload_bytes: number;
  max_dump_bytes: number;
  chunk_size: number;
  free_bytes: number;
  keep_dumps: boolean;
}

export interface InboxFile {
  name: string;
  size: number;
  mtime: number;
}

export interface ResultFile {
  name: string;
  size: number;
}

export type MitreRef = [string, string] | null;

export interface NetworkIoc {
  type: string;
  value: string;
  defanged?: string;
  status?: string;
  state?: string;
  confidence?: string;
  source?: string;
  port?: number | string | null;
  proto?: string;
  local?: string;
  pid?: number | null;
  process?: string;
}

export interface FileIoc {
  path: string;
  behavior?: string;
  confidence?: string;
}

export interface RegistryIoc {
  key: string;
  behavior?: string;
  standalone_ioc?: boolean;
}

export interface MutexIoc {
  value: string;
  process?: string;
  pid?: number;
  confidence?: string;
}

export interface ProcessIoc {
  pid: number;
  ppid: number | null;
  name: string | null;
  cmdline: string | null;
  create_time?: string | null;
  reasons?: string[];
  /** Memory dumps: image path (dlllist) and matching FILE_OBJECTs (filescan). */
  image_path?: string | null;
  file_objects?: { offset: string; path: string }[];
  hashes?: FileHash[];
}

/** Hash of a file recovered from memory (pslist --dump / dumpfiles). */
export interface FileHash {
  pid?: number;
  process?: string;
  source: string;
  path: string | null;
  size: number;
  md5: string;
  sha1: string;
  sha256: string;
}

export interface ServiceIoc {
  name: string;
  state?: string;
  binary?: string;
  dll?: string;
}

export interface MitreTechnique {
  technique_id: string;
  technique_name: string;
  evidence?: string;
}

export interface ToolAlert {
  tool: string;
  title: string;
  points: number;
  count: number;
  mitre: MitreRef;
  examples?: Record<string, string>[];
}

export interface ToolResult {
  tool: string;
  inputs: number;
  status: string;
  rows: number;
  alerts: number;
  outputs: ResultFile[];
}

export interface Scoring {
  total: number;
  max: number;
  verdict?: string;
  breakdown: { points: number; reason: string }[];
  trust_reductions: { points: number; reason: string }[];
}

export interface Iocs {
  analysis?: string;
  tool?: string;
  timestamp?: string;
  sample_info?: { filename?: string; size?: number; file_type?: string; [k: string]: unknown };
  sha256?: string;
  suspicion_score?: number;
  verdict?: string;
  network?: NetworkIoc[];
  filesystem?: FileIoc[];
  registry?: RegistryIoc[];
  mutexes?: MutexIoc[];
  processes?: ProcessIoc[];
  hashes?: FileHash[];
  services?: ServiceIoc[];
  mitre_attck?: MitreTechnique[];
  alerts?: ToolAlert[];
  tools?: ToolResult[];
  scoring?: Scoring;
}

/** One line of the live analysis log (SSE). */
export type LogEvent = { type: 'log'; seq: number; line: string } | { type: 'done'; status: SampleStatus };
