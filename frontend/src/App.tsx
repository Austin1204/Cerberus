import { useState } from "react";
import { BrowserRouter, NavLink, Navigate, Route, Routes } from "react-router-dom";
import { clearAuth, getStoredUser } from "./api/client";
import type { AuthUser } from "./types";
import AdminAuditPage from "./pages/AdminAuditPage";
import AlertsIncidentsPage from "./pages/AlertsIncidentsPage";
import AnalyticsPage from "./pages/AnalyticsPage";
import ChatPage from "./pages/ChatPage";
import DashboardPage from "./pages/DashboardPage";
import LoginPage from "./pages/LoginPage";

export default function App() {
  const [user, setUser] = useState<AuthUser | null>(() => getStoredUser());

  const handleLogout = () => {
    clearAuth();
    setUser(null);
  };

  return (
    <BrowserRouter>
      <header className="topbar">
        <div className="nav-links">
          <strong>Cerberus SOC</strong>
          {user && (
            <>
              <NavLink to="/" end>Dashboard</NavLink>
              {user.role !== "Management" && (
                <>
                  <NavLink to="/alerts">Alerts &amp; Incidents</NavLink>
                  <NavLink to="/chat">AI SOC Chat</NavLink>
                </>
              )}
              <NavLink to="/analytics">Analytics</NavLink>
              {user.role === "Administrator" && <NavLink to="/admin">Admin &amp; Audit</NavLink>}
            </>
          )}
        </div>
        <div className="row">
          {user ? (
            <>
              <span className="badge">{user.username} ({user.role})</span>
              <button className="secondary" onClick={handleLogout}>Logout</button>
            </>
          ) : (
            <NavLink to="/login">Login</NavLink>
          )}
        </div>
      </header>

      <main className="container">
        <Routes>
          <Route path="/login" element={<LoginPage onLogin={setUser} />} />
          <Route path="/" element={user ? <DashboardPage user={user} /> : <Navigate to="/login" replace />} />
          <Route
            path="/alerts"
            element={
              user && user.role !== "Management" ? (
                <AlertsIncidentsPage user={user} />
              ) : (
                <Navigate to={user ? "/analytics" : "/login"} replace />
              )
            }
          />
          <Route
            path="/chat"
            element={
              user && user.role !== "Management" ? (
                <ChatPage />
              ) : (
                <Navigate to={user ? "/analytics" : "/login"} replace />
              )
            }
          />
          <Route path="/analytics" element={user ? <AnalyticsPage /> : <Navigate to="/login" replace />} />
          <Route
            path="/admin"
            element={
              user && user.role === "Administrator" ? (
                <AdminAuditPage />
              ) : (
                <Navigate to={user ? "/" : "/login"} replace />
              )
            }
          />
        </Routes>
      </main>
    </BrowserRouter>
  );
}
