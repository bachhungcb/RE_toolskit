import { lazy, Suspense, useEffect } from 'react';
import { QueryClient, QueryClientProvider, useQueryClient } from '@tanstack/react-query';
import { BrowserRouter, Route, Routes } from 'react-router';
import { ApiError, setUnauthorizedHandler } from '@/lib/api';
import { qk, useMe } from '@/hooks/queries';
import { Loading } from '@/components/ui';
import { Layout } from '@/app/Layout';
import { LoginPage } from '@/features/auth/LoginPage';
import { HomePage } from '@/features/samples/HomePage';

// Heavy screens load on demand: the sample page pulls in the Markdown renderer.
const SamplePage = lazy(() => import('@/features/samples/SamplePage'));
const SettingsPage = lazy(() => import('@/features/auth/SettingsPage'));
const IntelPage = lazy(() => import('@/features/intel/IntelPage'));
const IntelJobPage = lazy(() => import('@/features/intel/IntelJobPage'));

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: (count, err) => !(err instanceof ApiError && err.status < 500) && count < 2,
    },
  },
});

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <AuthGate />
      </BrowserRouter>
    </QueryClientProvider>
  );
}

function AuthGate() {
  const qc = useQueryClient();
  const me = useMe();
  // Any 401 from the API signs the user out of the UI.
  useEffect(() => setUnauthorizedHandler(() => qc.setQueryData(qk.me, null)), [qc]);

  if (me.isPending) return <Loading />;
  if (!me.data || me.data.mfa_pending) {
    return <LoginPage pendingMFA={!!me.data?.mfa_pending} onDone={() => qc.invalidateQueries({ queryKey: qk.me })} />;
  }
  return (
    <Routes>
      <Route element={<Layout me={me.data} />}>
        <Route index element={<HomePage vtEnabled={me.data.vt_enabled} />} />
        <Route
          path="samples/:sha"
          element={
            <Suspense fallback={<Loading />}>
              <SamplePage />
            </Suspense>
          }
        />
        <Route
          path="intel"
          element={
            <Suspense fallback={<Loading />}>
              <IntelPage />
            </Suspense>
          }
        />
        <Route
          path="intel/:id"
          element={
            <Suspense fallback={<Loading />}>
              <IntelJobPage />
            </Suspense>
          }
        />
        <Route
          path="settings"
          element={
            <Suspense fallback={<Loading />}>
              <SettingsPage me={me.data} />
            </Suspense>
          }
        />
        <Route path="*" element={<div className="muted">Không tìm thấy trang.</div>} />
      </Route>
    </Routes>
  );
}
