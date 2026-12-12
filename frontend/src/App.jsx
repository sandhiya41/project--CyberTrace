import React, { useEffect, useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes, useNavigate } from 'react-router-dom';
import DashboardLayout from './components/DashboardLayout';
import AuthPage from './pages/AuthPage';
import LandingPage from './pages/LandingPage';
import AttackGraphPage from './dashboard/AttackGraphPage';
import AssistantPage from './dashboard/AssistantPage';
import EvidencePage from './dashboard/EvidencePage';
import InvestigationsPage from './dashboard/InvestigationsPage';
import OverviewDashboard from './dashboard/OverviewDashboard';
import ReportsCustodyPage from './dashboard/ReportsCustodyPage';
import ThreatAnalysisPage from './dashboard/ThreatAnalysisPage';
import TimelinePage from './dashboard/TimelinePage';
import { api, clearStoredSession, getStoredToken, getStoredUser } from './services/api';

function ProtectedWorkspace({ user, onLogout }) {
  const navigate = useNavigate();
  const [investigations, setInvestigations] = useState([]);
  const [activeInvestigationId, setActiveInvestigationId] = useState(null);
  const [demoLoading, setDemoLoading] = useState(false);

  const loadInvestigations = async (preferredId = null) => {
    try {
      const res = await api.listInvestigations();
      const items = res.investigations || [];
      setInvestigations(items);
      if (preferredId) {
        setActiveInvestigationId(preferredId);
      } else if (items.length > 0 && !items.some((i) => i.id === activeInvestigationId)) {
        setActiveInvestigationId(items[0].id);
      }
    } catch {
      // Handled by api unauthorized event if expired
    }
  };

  useEffect(() => {
    loadInvestigations();
  }, []);

  const handleRunDemo = async (dataset = 'ssh') => {
    setDemoLoading(true);
    try {
      const res = await api.createDemoInvestigation(dataset);
      await loadInvestigations(res.investigation.id);
      navigate('/dashboard/timeline');
    } finally {
      setDemoLoading(false);
    }
  };

  const handleInvestigationCreated = (inv) => {
    setInvestigations((prev) => [inv, ...prev]);
    setActiveInvestigationId(inv.id);
  };

  return (
    <DashboardLayout
      user={user}
      investigations={investigations}
      activeInvestigationId={activeInvestigationId}
      onSelectInvestigation={setActiveInvestigationId}
      onRunDemo={handleRunDemo}
      demoLoading={demoLoading}
      onLogout={onLogout}
    >
      <Routes>
        <Route
          index
          element={
            <OverviewDashboard
              onSelectInvestigation={setActiveInvestigationId}
              onRunDemo={handleRunDemo}
              onInvestigationCreated={handleInvestigationCreated}
            />
          }
        />
        <Route
          path="investigations"
          element={
            <InvestigationsPage
              investigations={investigations}
              onSelectInvestigation={setActiveInvestigationId}
              onInvestigationCreated={handleInvestigationCreated}
              onRunDemo={handleRunDemo}
            />
          }
        />
        <Route
          path="evidence"
          element={
            <EvidencePage
              activeInvestigationId={activeInvestigationId}
              onRefreshCases={() => loadInvestigations(activeInvestigationId)}
            />
          }
        />
        <Route
          path="threats"
          element={<ThreatAnalysisPage activeInvestigationId={activeInvestigationId} />}
        />
        <Route
          path="timeline"
          element={<TimelinePage activeInvestigationId={activeInvestigationId} />}
        />
        <Route
          path="graph"
          element={<AttackGraphPage activeInvestigationId={activeInvestigationId} />}
        />
        <Route
          path="assistant"
          element={<AssistantPage activeInvestigationId={activeInvestigationId} />}
        />
        <Route
          path="reports"
          element={<ReportsCustodyPage activeInvestigationId={activeInvestigationId} />}
        />
      </Routes>
    </DashboardLayout>
  );
}

export default function App() {
  const [user, setUser] = useState(() => (getStoredToken() ? getStoredUser() : null));

  useEffect(() => {
    const handleUnauthorized = () => setUser(null);
    window.addEventListener('cybertrace:unauthorized', handleUnauthorized);

    if (getStoredToken()) {
      api
        .getMe()
        .then((res) => setUser(res.user))
        .catch(() => {
          clearStoredSession();
          setUser(null);
        });
    }

    return () => window.removeEventListener('cybertrace:unauthorized', handleUnauthorized);
  }, []);

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch {
      // ignore if token already expired
    }
    clearStoredSession();
    setUser(null);
  };

  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<LandingPage isAuthenticated={Boolean(user)} />} />
        <Route
          path="/login"
          element={user ? <Navigate to="/dashboard" replace /> : <AuthPage mode="login" onAuthSuccess={setUser} />}
        />
        <Route
          path="/register"
          element={
            user ? <Navigate to="/dashboard" replace /> : <AuthPage mode="register" onAuthSuccess={setUser} />
          }
        />
        <Route
          path="/dashboard/*"
          element={
            user ? (
              <ProtectedWorkspace user={user} onLogout={handleLogout} />
            ) : (
              <Navigate to="/login" replace />
            )
          }
        />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  );
}
