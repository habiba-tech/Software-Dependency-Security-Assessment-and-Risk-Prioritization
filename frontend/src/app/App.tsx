import { Suspense, lazy } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { AppLayout } from "../components/layout/AppLayout";
import { LoadingBlock } from "../components/ui/LoadingBlock";
import { ProtectedRoute, PublicOnlyRoute, RoleRoute } from "../auth/RouteGuards";
import { PREVIEW_MODE } from "../api/config";

const OverviewPage = lazy(() => import("../pages/OverviewPage").then((m) => ({ default: m.OverviewPage })));
const PlaceholderPage = lazy(() => import("../pages/PlaceholderPage").then((m) => ({ default: m.PlaceholderPage })));
const LoginPage = lazy(() => import("../pages/LoginPage").then((m) => ({ default: m.LoginPage })));
const RegisterPage = lazy(() => import("../pages/RegisterPage").then((m) => ({ default: m.RegisterPage })));
const ForgotPasswordPage = lazy(() => import("../pages/ForgotPasswordPage").then((m) => ({ default: m.ForgotPasswordPage })));
const ResetPasswordPage = lazy(() => import("../pages/ResetPasswordPage").then((m) => ({ default: m.ResetPasswordPage })));
const AccessDeniedPage = lazy(() => import("../pages/AccessDeniedPage").then((m) => ({ default: m.AccessDeniedPage })));
const ProjectsPage = lazy(() => import("../pages/ProjectsPage").then((m) => ({ default: m.ProjectsPage })));
const ProjectDetailPage = lazy(() => import("../pages/ProjectDetailPage").then((m) => ({ default: m.ProjectDetailPage })));
const UploadPage = lazy(() => import("../pages/UploadPage").then((m) => ({ default: m.UploadPage })));
const AssessmentPage = lazy(() => import("../pages/AssessmentPage").then((m) => ({ default: m.AssessmentPage })));
const FindingsPage = lazy(() => import("../pages/FindingsPage").then((m) => ({ default: m.FindingsPage })));
const RankingsPage = lazy(() => import("../pages/RankingsPage").then((m) => ({ default: m.RankingsPage })));
const SensitivityPage = lazy(() => import("../pages/SensitivityPage").then((m) => ({ default: m.SensitivityPage })));
const HistoryPage = lazy(() => import("../pages/HistoryPage").then((m) => ({ default: m.HistoryPage })));
const ReportPage = lazy(() => import("../pages/ReportPage").then((m) => ({ default: m.ReportPage })));

function Loading() {
  return (
    <div className="p-4 sm:p-6">
      <LoadingBlock label="Loading page..." />
    </div>
  );
}

function DashboardRoutes() {
  return (
    <Route element={<AppLayout />}>
      <Route index element={<OverviewPage />} />
      <Route path="projects" element={<ProjectsPage />} />
      <Route path="projects/:projectId" element={<ProjectDetailPage />} />
      <Route path="projects/:projectId/upload" element={<UploadPage />} />
      <Route path="projects/:projectId/history" element={<HistoryPage />} />
      <Route path="assessments/:assessmentId" element={<AssessmentPage />} />
      <Route path="assessments/:assessmentId/findings" element={<FindingsPage />} />
      <Route path="assessments/:assessmentId/rankings" element={<RankingsPage />} />
      <Route path="assessments/:assessmentId/sensitivity" element={<SensitivityPage />} />
      <Route path="assessments/:assessmentId/report" element={<ReportPage />} />
      <Route path="findings" element={<PlaceholderPage title="Findings" description="Select an assessment to view findings." />} />
      <Route path="rankings" element={<PlaceholderPage title="Risk Rankings (A/B/C)" description="Select an assessment to view rankings." />} />
      <Route path="sensitivity" element={<PlaceholderPage title="Sensitivity (SA1-SA10)" description="Select an assessment to view sensitivity results." />} />
      <Route path="history" element={<PlaceholderPage title="History & Compare" description="Select a project to view assessment history and comparison." />} />
      <Route path="research" element={<PlaceholderPage title="Research (read-only)" description="Curated research preparation and result summaries. No ground-truth labeling UI." />} />
      <Route path="reports" element={<PlaceholderPage title="Reports" description="Select an assessment to download its report artifact." />} />
      <Route path="settings" element={<PlaceholderPage title="Settings" description="Profile, sessions, and account settings. (Preview: no real session.)" />} />
      <Route path="upload" element={<PlaceholderPage title="Upload & Analyze" description="Select a project first, then upload package.json and package-lock.json." />} />
      <Route path="access-denied" element={<AccessDeniedPage />} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Route>
  );
}

export default function App() {
  const routes = PREVIEW_MODE ? (
    <Routes>
      {DashboardRoutes()}
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />
      <Route path="/forgot-password" element={<ForgotPasswordPage />} />
      <Route path="/reset-password" element={<ResetPasswordPage />} />
    </Routes>
  ) : (
    <Routes>
      <Route element={<PublicOnlyRoute />}>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/register" element={<RegisterPage />} />
        <Route path="/forgot-password" element={<ForgotPasswordPage />} />
        <Route path="/reset-password" element={<ResetPasswordPage />} />
      </Route>
      <Route element={<ProtectedRoute />}>
        <Route element={<AppLayout />}>
          <Route index element={<OverviewPage />} />
          <Route path="projects" element={<ProjectsPage />} />
          <Route path="projects/:projectId" element={<ProjectDetailPage />} />
          <Route element={<RoleRoute allow={["developer"]} />}>
            <Route path="projects/:projectId/upload" element={<UploadPage />} />
          </Route>
          <Route path="projects/:projectId/history" element={<HistoryPage />} />
          <Route path="assessments/:assessmentId" element={<AssessmentPage />} />
          <Route path="assessments/:assessmentId/findings" element={<FindingsPage />} />
          <Route path="assessments/:assessmentId/rankings" element={<RankingsPage />} />
          <Route path="assessments/:assessmentId/sensitivity" element={<SensitivityPage />} />
          <Route path="assessments/:assessmentId/report" element={<ReportPage />} />
          <Route path="findings" element={<PlaceholderPage title="Findings" description="Select an assessment to view findings." />} />
          <Route path="rankings" element={<PlaceholderPage title="Risk Rankings (A/B/C)" description="Select an assessment to view rankings." />} />
          <Route path="sensitivity" element={<PlaceholderPage title="Sensitivity (SA1-SA10)" description="Select an assessment to view sensitivity results." />} />
          <Route path="history" element={<PlaceholderPage title="History & Compare" description="Select a project to view assessment history and comparison." />} />
          <Route path="research" element={<PlaceholderPage title="Research (read-only)" description="Curated research preparation and result summaries. No ground-truth labeling UI." />} />
          <Route path="reports" element={<PlaceholderPage title="Reports" description="Select an assessment to download its report artifact." />} />
          <Route element={<RoleRoute allow={["developer"]} />}>
            <Route path="settings" element={<PlaceholderPage title="Settings" description="Profile, sessions, and account settings." />} />
            <Route path="upload" element={<PlaceholderPage title="Upload & Analyze" description="Select a project first, then upload package.json and package-lock.json." />} />
          </Route>
          <Route path="access-denied" element={<AccessDeniedPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Route>
    </Routes>
  );

  return <Suspense fallback={<Loading />}>{routes}</Suspense>;
}
