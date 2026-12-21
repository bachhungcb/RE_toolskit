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

/** Behavior rule hit (worker/behaviors, Practical Malware Analysis ch. 11). */
export interface BehaviorHit {
  id: string;
  family: string;
  title: string;
  detail?: string;
  mitre: MitreRef;
  points?: number;
  points_applied?: number;
  evidence: string[];
  apis?: string[];
  note?: string;
  /** Functions IDA tied to the behavior (IDA stage). */
  ida_functions?: string[];
  source?: string;
}

/** Process names a behavior points at (lsass.exe, winlogon.exe ...). */
export interface ProcessContext {
  name: string;
  behavior?: string;
  standalone_ioc?: boolean;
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
  behaviors?: BehaviorHit[];
  process_context?: ProcessContext[];
  tools?: ToolResult[];
  scoring?: Scoring;
  /** Summary written by the IDA Pro stage (details in ida_analysis.json). */
  ida?: IdaSummary;
}

// ── IDA Pro stage (worker/idatriage) ──

export interface IdaCapability {
  category: string;
  apis: string[];
  dynamic_apis: string[];
  functions: string[];
  function_count: number;
  mitre: MitreRef;
  high_risk: boolean;
}

export interface IdaAntiAnalysis {
  label: string;
  mitre: MitreRef;
  functions: string[];
}

export interface IdaSummary {
  version: string;
  ida_version?: string;
  processor?: string;
  bits?: number;
  file_format?: string;
  decompiler: boolean;
  capabilities: IdaCapability[];
  anti_analysis: IdaAntiAnalysis[];
}

export interface IdaFunction {
  ea: string;
  name: string;
  size: number;
  lib: boolean;
  thunk: boolean;
  callers: number;
  callees: number;
  apis: string[];
  strings: number;
  xor: number;
  score: number;
}

export interface IdaKeyFunction {
  ea: string;
  name: string;
  score: number;
  reasons: string[];
  apis: string[];
  kind: 'pseudocode' | 'disasm';
  code: string;
  truncated: boolean;
  strings: string[];
}

export interface IdaImport {
  module: string;
  name: string;
  ea: string;
  refs: number;
  callers: string[];
  category: string | null;
}

export interface IdaString {
  ea: string;
  value: string;
  len: number;
  type: 'ascii' | 'utf16';
  xrefs: string[];
  xref_count: number;
}

export interface IdaSuspiciousApi {
  api: string;
  category: string | null;
  imported: boolean;
  module: string;
  callers: { func: string; ea: string }[];
}

export interface IdaDynamicApi {
  api: string;
  category: string;
  string_ea: string;
  xrefs: string[];
}

export interface IdaAnalysis {
  tool: string;
  meta: { ida_version?: string; processor?: string; bits?: number; file_format?: string; imagebase?: string };
  decompiler: boolean;
  timing?: { auto_analysis_s: number; total_s: number };
  stats: Record<string, number>;
  segments: { name: string; start: string; end: string; size: number; perm: string; class: string }[];
  entry_points: { ordinal: number; ea: string; name: string }[];
  imports: IdaImport[];
  suspicious_apis: IdaSuspiciousApi[];
  dynamic_apis: IdaDynamicApi[];
  anti_analysis: {
    instructions: { func: string; ea: string; special: Record<string, number>; peb: number }[];
    strings: { value: string; match: string; ea: string; xrefs: string[] }[];
  };
  xor_functions: { func: string; ea: string; xor: number; size: number }[];
  key_functions: IdaKeyFunction[];
  functions: IdaFunction[];
  strings: IdaString[];
  errors: string[];
}

/** One line of the live analysis log (SSE). */
export type LogEvent = { type: 'log'; seq: number; line: string } | { type: 'done'; status: SampleStatus };

// ---------- Domain / IP threat assessment (intel worker) ----------

export type IntelLevel = 'Độc hại' | 'Nghi ngờ' | 'Rủi ro thấp' | 'An toàn';
export type IntelStatus = 'queued' | 'running' | 'done' | 'error';

export interface IntelTarget {
  value: string;
  kind: 'domain' | 'ip';
  input?: string;
}

export interface IntelJob {
  id: string;
  title: string;
  count: number;
  status: IntelStatus;
  error: string | null;
  summary: Partial<Record<IntelLevel, number>> | null;
  vt: boolean;
  probe: boolean;
  created_at: number;
  started_at: number | null;
  finished_at: number | null;
}

/** The seven checklist columns of the Excel template (F..L). */
export interface IntelColumns {
  reputation?: string;
  campaigns?: string;
  hidden?: string;
  whois?: string;
  hosting?: string;
  active?: string;
  services?: string;
}

export interface IntelResult {
  index: number;
  value: string;
  kind: 'domain' | 'ip';
  input: string;
  level: IntelLevel;
  points?: number;
  description: string;
  recommendation: string;
  registered_domain?: string;
  evidence?: { strong: string[]; risks: { points: number; text: string }[]; good: string[] };
  columns: IntelColumns;
  links?: Record<string, string>;
  sources?: Record<string, unknown>;
  duration?: number;
  error?: string;
}

export interface IntelSourcesState {
  virustotal?: boolean;
  otx?: boolean;
  otx_key?: boolean;
  abuseipdb?: boolean;
  urlhaus?: boolean;
  threatfox?: boolean;
  internetdb?: boolean;
  rdap?: boolean;
  dns?: boolean;
  vt_rate_per_min?: number;
}

export interface IntelResultFile {
  started_at: number;
  finished_at: number | null;
  total: number;
  done: number;
  options: { vt: boolean; probe: boolean };
  sources: IntelSourcesState;
  summary?: Partial<Record<IntelLevel, number>>;
  results: IntelResult[];
}

export interface IntelJobDetail {
  job: IntelJob;
  targets: IntelTarget[];
  result: IntelResultFile | null;
  has_xlsx: boolean;
}

export interface IntelSources {
  online: boolean;
  max_targets: number;
  sources?: IntelSourcesState;
}

// ── Dynamic analysis (sandbox agent on the analyst's PC) ──

export type DynStatus = 'queued' | 'running' | 'done' | 'error';

export interface DynOptions {
  duration: number;
  args: string;
  dll_export: string;
  dump: boolean;
  no_autoruns: boolean;
}

export interface DynJob {
  id: string;
  sha256: string;
  status: DynStatus;
  options: DynOptions;
  progress: string | null;
  error: string | null;
  agent: string | null;
  score: number | null;
  verdict: string | null;
  created_at: number;
  claimed_at: number | null;
  finished_at: number | null;
}

export interface DynAgent {
  name: string;
  version: string;
  last_seen: number;
}

export interface DynInfo {
  enabled: boolean;
  agent: DynAgent | null;
  jobs: DynJob[];
  files: ResultFile[];
}

export interface DynBehavior {
  id: string;
  title: string;
  severity: 'high' | 'medium' | 'low';
  reference: string;
  evidence: string[];
}

export interface DynNetworkIoc {
  type: 'domain' | 'url' | 'ipv4' | 'tls_sni';
  value: string;
  defanged: string;
  status?: string;
  method?: string;
  user_agent?: string;
  ports?: number[];
  confidence: string;
  evidence: string;
}

export interface DynFileIoc {
  path: string;
  raw_path: string;
  behavior: string;
  process?: string;
  sha256?: string;
  size?: number | null;
  new_path?: string;
  confidence: string;
}

export interface DynRegistryIoc {
  key: string;
  behavior: string;
  data?: string;
  type?: string;
  process?: string;
  persistence?: boolean;
}

export interface DynProcess {
  name: string;
  pid: number;
  parent_pid: number | null;
  image: string;
  command_line: string;
}

export interface DynIocs {
  dynamic_score: number;
  verdict: string;
  run: { start_utc?: string; end_utc?: string; duration_s?: number; launcher?: string; snapshot?: string };
  network: DynNetworkIoc[];
  filesystem: DynFileIoc[];
  registry: DynRegistryIoc[];
  process_context: DynProcess[];
  dropped_files: { path: string; sha256: string; size: number; is_pe: boolean }[];
  persistence: { type: string; location: string; entry: string; launch: string }[];
  behaviors: DynBehavior[];
  signatures: { suricata: string[] };
}
