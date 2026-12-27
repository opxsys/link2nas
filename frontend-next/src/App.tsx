import { Routes, Route, Navigate } from 'react-router-dom'
import AppShell from '@/components/layout/AppShell'
import ProtectedRoute from '@/components/auth/ProtectedRoute'
import MagnetResumeGate from '@/components/auth/MagnetResumeGate'
import Magnet from '@/pages/Magnet'
import LoginPage from '@/pages/Auth/LoginPage'
import Dashboard from '@/pages/Dashboard'
import Jobs from '@/pages/Jobs'
import { useIntegrationSettings } from '@/lib/useIntegrationSettings'
import { useProwlarrSearchAvailable } from '@/lib/useProwlarrSearchAvailable'
import { lazyPage } from '@/lib/lazyPage'

// Loaded when first visited. The pages people land on stay in the first file:
// sign-in, Dashboard, Jobs and the magnet handler.
const MagicLoginConfirmPage = lazyPage(() => import('@/pages/Auth/MagicLoginConfirmPage'))
const OidcCallbackPage = lazyPage(() => import('@/pages/Auth/OidcCallbackPage'))
const ResetPasswordPage = lazyPage(() => import('@/pages/Auth/ResetPasswordPage'))
const InvitePage = lazyPage(() => import('@/pages/Auth/InvitePage'))
const VerifyEmailPage = lazyPage(() => import('@/pages/Auth/VerifyEmailPage'))
const NewJob = lazyPage(() => import('@/pages/NewJob'))
const Prowlarr = lazyPage(() => import('@/pages/Prowlarr'))
const Notifications = lazyPage(() => import('@/pages/Notifications'))
const Settings = lazyPage(() => import('@/pages/Settings'))
const Admin = lazyPage(() => import('@/pages/Admin'))
const Announcements = lazyPage(() => import('@/pages/Announcements'))
const Maintenance = lazyPage(() => import('@/pages/Maintenance'))
const NotFound = lazyPage(() => import('@/pages/NotFound'))

// Resolves the user's home_page preference and immediately redirects.
// Renders null while settings load so Dashboard never flashes before a redirect.
function HomeRedirect() {
  const { settings, loading: settingsLoading } = useIntegrationSettings()
  const { available: prowlarrAvailable, loading: prowlarrLoading } = useProwlarrSearchAvailable()

  if (settingsLoading || prowlarrLoading) return null

  const page = settings?.home_page || 'dashboard'
  if (page === 'jobs') return <Navigate to="/jobs" replace />
  if (page === 'prowlarr' && prowlarrAvailable) return <Navigate to="/prowlarr" replace />
  return <Navigate to="/dashboard" replace />
}

export default function App() {
  return (
    <Routes>
      {/* Public auth routes — no sidebar */}
      <Route path="login" element={<LoginPage />} />
      <Route path="magic-login" element={<MagicLoginConfirmPage />} />
      <Route path="oidc/callback" element={<OidcCallbackPage />} />
      <Route path="reset-password" element={<ResetPasswordPage />} />
      <Route path="invite" element={<InvitePage />} />
      <Route path="verify-email" element={<VerifyEmailPage />} />

      {/* Protected app routes — redirect to /login if no token */}
      <Route element={<ProtectedRoute />}>
        <Route element={<MagnetResumeGate />}>
          <Route element={<AppShell />}>
            {/* Index applies the home_page preference then redirects — never stays here */}
            <Route index element={<HomeRedirect />} />
            {/* Dashboard has its own stable route — always accessible from the sidebar */}
            <Route path="dashboard" element={<Dashboard />} />
            <Route path="jobs" element={<Jobs />} />
            <Route path="jobs/new" element={<NewJob />} />
            <Route path="magnet" element={<Magnet />} />
            <Route path="prowlarr" element={<Prowlarr />} />
            <Route path="announcements" element={<Announcements />} />
            <Route path="notifications" element={<Notifications />} />
            <Route path="settings" element={<Settings />} />
            <Route path="admin" element={<Admin />} />
            <Route path="maintenance" element={<Maintenance />} />
            <Route path="*" element={<NotFound />} />
          </Route>
        </Route>
      </Route>
    </Routes>
  )
}
