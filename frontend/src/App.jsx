import React, { useState } from 'react';
import { AuthProvider, useAuth } from './AuthContext';
import { Login } from './Login';
import { Register } from './Register';
import { UserProfile } from './UserProfile';
import { AdminDashboard } from './AdminDashboard';
import { ShieldAlert, LogOut, LayoutDashboard, User } from 'lucide-react';

const Navigation = ({ currentTab, setCurrentTab }) => {
  const { user, logout } = useAuth();

  if (!user) return null;

  return (
    <nav className="nav-container">
      <div className="nav-logo">
        🛡️ SecureAuth <span style={{ fontSize: '0.75rem', fontWeight: 'normal', color: '#94a3b8' }}>v1.0</span>
      </div>
      <div className="nav-links">
        <button
          onClick={() => setCurrentTab('profile')}
          className="btn-secondary"
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.5rem',
            backgroundColor: currentTab === 'profile' ? '#334155' : 'transparent',
            color: currentTab === 'profile' ? '#ffffff' : '#cbd5e1'
          }}
        >
          <User size={16} /> My Account
        </button>

        {user.role === 'admin' && (
          <button
            onClick={() => setCurrentTab('dashboard')}
            className="btn-secondary"
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.5rem',
              backgroundColor: currentTab === 'dashboard' ? '#334155' : 'transparent',
              color: currentTab === 'dashboard' ? '#ffffff' : '#cbd5e1'
            }}
          >
            <LayoutDashboard size={16} /> Threat Dashboard
          </button>
        )}

        <div className="nav-user" style={{ borderLeft: '1px solid #475569', paddingLeft: '1.5rem' }}>
          <span className="user-badge">{user.role}</span>
          <span style={{ fontSize: '0.875rem', color: '#cbd5e1', fontWeight: '500' }}>{user.email}</span>
          <button onClick={logout} className="btn-secondary" style={{ color: '#f87171', borderColor: '#f87171' }}>
            <LogOut size={16} />
          </button>
        </div>
      </div>
    </nav>
  );
};

const MainAppContent = () => {
  const { user, loading } = useAuth();
  const [currentView, setCurrentView] = useState('login'); // login, register
  const [currentTab, setCurrentTab] = useState('profile'); // profile, dashboard

  if (loading) {
    return (
      <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '100vh' }}>
        <h2>Starting Secure Authenticator Application...</h2>
      </div>
    );
  }

  // Auth flow
  if (!user) {
    if (currentView === 'register') {
      return <Register onToggleView={() => setCurrentView('login')} />;
    }
    return <Login onToggleView={() => setCurrentView('register')} />;
  }

  // Authenticated state with navigation tabs
  return (
    <>
      <Navigation currentTab={currentTab} setCurrentTab={setCurrentTab} />
      <main style={{ flex: 1 }}>
        {currentTab === 'dashboard' && user.role === 'admin' ? (
          <AdminDashboard />
        ) : (
          <UserProfile />
        )}
      </main>
    </>
  );
};

function App() {
  return (
    <AuthProvider>
      <MainAppContent />
    </AuthProvider>
  );
}

export default App;
