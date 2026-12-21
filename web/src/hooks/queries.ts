import { keepPreviousData, useQuery, type QueryClient } from '@tanstack/react-query';
import { api } from '@/lib/api';
import type {
  DynInfo,
  DynIocs,
  IdaAnalysis,
  InboxFile,
  IntelJob,
  IntelJobDetail,
  IntelSources,
  Iocs,
  Limits,
  Me,
  ResultFile,
  Sample,
} from '@/lib/types';

// Query keys in one place so invalidation never drifts from the fetchers.
export const qk = {
  me: ['me'] as const,
  samples: (q: string) => ['samples', q] as const,
  sample: (sha: string) => ['sample', sha] as const,
  report: (sha: string) => ['sample', sha, 'report'] as const,
  iocs: (sha: string) => ['sample', sha, 'iocs'] as const,
  files: (sha: string) => ['sample', sha, 'files'] as const,
  ida: (sha: string) => ['sample', sha, 'ida'] as const,
  dynamic: (sha: string) => ['sample', sha, 'dynamic'] as const,
  dynamicIocs: (sha: string, jobId: string) => ['sample', sha, 'dynamic', 'iocs', jobId] as const,
  dynamicReport: (sha: string, jobId: string) => ['sample', sha, 'dynamic', 'report', jobId] as const,
  limits: ['limits'] as const,
  inbox: ['inbox'] as const,
  intelJobs: ['intel'] as const,
  intelJob: (id: string) => ['intel', id] as const,
  intelSources: ['intel', 'sources'] as const,
};

const isActive = (s?: Pick<Sample, 'status'>) => s?.status === 'queued' || s?.status === 'running';

export function useMe() {
  return useQuery({
    queryKey: qk.me,
    queryFn: () => api<Me>('/api/me'),
    retry: false,
    staleTime: 60_000,
  });
}

export function useSamples(q: string) {
  return useQuery<Sample[]>({
    queryKey: qk.samples(q),
    queryFn: ({ signal }) =>
      api<{ samples: Sample[] }>('/api/samples', { query: { q, limit: 200 }, signal }).then((r) => r.samples),
    placeholderData: keepPreviousData,
    // Poll only while something is in progress.
    refetchInterval: (query) => (query.state.data?.some(isActive) ? 3000 : false),
  });
}

export function useSample(sha: string) {
  return useQuery({
    queryKey: qk.sample(sha),
    queryFn: ({ signal }) => api<Sample>(`/api/samples/${sha}`, { signal }),
  });
}

export function useReport(sha: string, enabled: boolean) {
  return useQuery({
    queryKey: qk.report(sha),
    queryFn: ({ signal }) => api<string>(`/api/samples/${sha}/report`, { signal }),
    enabled,
    staleTime: Infinity,
  });
}

export function useIocs(sha: string, enabled: boolean) {
  return useQuery({
    queryKey: qk.iocs(sha),
    queryFn: ({ signal }) => api<Iocs>(`/api/samples/${sha}/iocs`, { signal }),
    enabled,
    staleTime: Infinity,
  });
}

export function useResultFiles(sha: string, enabled: boolean) {
  return useQuery({
    queryKey: qk.files(sha),
    queryFn: ({ signal }) => api<{ files: ResultFile[] }>(`/api/samples/${sha}/files`, { signal }).then((r) => r.files),
    enabled,
    staleTime: Infinity,
  });
}

/** IDA Pro export (only exists when the optional IDA stage ran on a PE/ELF sample). */
export function useIda(sha: string, enabled: boolean) {
  return useQuery({
    queryKey: qk.ida(sha),
    queryFn: ({ signal }) => api<IdaAnalysis>(`/api/samples/${sha}/ida`, { signal }),
    enabled,
    staleTime: Infinity,
  });
}

const dynActive = (s?: { status: string }) => s?.status === 'queued' || s?.status === 'running';

/** Dynamic-analysis jobs of a sample + agent state; polls while a job is queued/running. */
export function useDynamic(sha: string) {
  return useQuery({
    queryKey: qk.dynamic(sha),
    queryFn: ({ signal }) => api<DynInfo>(`/api/samples/${sha}/dynamic`, { signal }),
    refetchInterval: (query) => (query.state.data?.jobs.some(dynActive) ? 3000 : 20_000),
  });
}

/** Results of the latest finished run (keyed by job so a new run refetches). */
export function useDynamicIocs(sha: string, jobId: string | undefined) {
  return useQuery({
    queryKey: qk.dynamicIocs(sha, jobId ?? ''),
    queryFn: ({ signal }) => api<DynIocs>(`/api/samples/${sha}/dynamic/files/IOCs_dynamic.json`, { signal }),
    enabled: !!jobId,
    staleTime: Infinity,
  });
}

export function useDynamicReport(sha: string, jobId: string | undefined, enabled: boolean) {
  return useQuery({
    queryKey: qk.dynamicReport(sha, jobId ?? ''),
    queryFn: ({ signal }) => api<string>(`/api/samples/${sha}/dynamic/files/report_dynamic.md`, { signal }),
    enabled: enabled && !!jobId,
    staleTime: Infinity,
  });
}

export function useLimits() {
  return useQuery({ queryKey: qk.limits, queryFn: () => api<Limits>('/api/limits'), staleTime: 30_000 });
}

export function useInbox() {
  return useQuery({
    queryKey: qk.inbox,
    queryFn: () => api<{ files: InboxFile[] }>('/api/inbox').then((r) => r.files),
  });
}

const intelActive = (s?: { status: string }) => s?.status === 'queued' || s?.status === 'running';

/** Domain / IP assessment jobs (newest first). */
export function useIntelJobs() {
  return useQuery({
    queryKey: qk.intelJobs,
    queryFn: ({ signal }) => api<{ jobs: IntelJob[] }>('/api/intel', { signal }).then((r) => r.jobs),
    refetchInterval: (query) => (query.state.data?.some(intelActive) ? 3000 : false),
  });
}

/** One job with its (partial while running) results; polls until it ends. */
export function useIntelJob(id: string) {
  return useQuery({
    queryKey: qk.intelJob(id),
    queryFn: ({ signal }) => api<IntelJobDetail>(`/api/intel/${id}`, { signal }),
    refetchInterval: (query) => (intelActive(query.state.data?.job) ? 2500 : false),
  });
}

/** Which intel sources the worker has keys for (empty when it is not running). */
export function useIntelSources() {
  return useQuery({
    queryKey: qk.intelSources,
    queryFn: () => api<IntelSources>('/api/intel/sources'),
    staleTime: 30_000,
  });
}

/** Drop cached results of a sample (re-run, analysis finished). */
export function invalidateSample(qc: QueryClient, sha: string) {
  return Promise.all([
    qc.invalidateQueries({ queryKey: qk.sample(sha) }),
    qc.invalidateQueries({ queryKey: ['samples'] }),
  ]);
}
