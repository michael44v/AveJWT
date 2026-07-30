import React, { useState, useEffect } from 'react';
import axios from 'axios';
import { useAuth } from './AuthContext';
import { ShieldAlert, LogOut, CheckCircle2 } from 'lucide-react';

export const UserProfile = () => {
  const { API_BASE_URL, logout, user } = useAuth();
  const [profile, setProfile] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  const fetchProfile = async () => {
    try {
      const response = await axios.get(`${API_BASE_URL}/me.php`);
      setProfile(response.data.user);
      setError('');
    } catch (err) {
      console.error(err);
      setError('Failed to fetch your protected profile info.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchProfile();
  }, []);

  if (loading) {
    return (
      <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '50vh' }}>
        <h3>Loading protected user profile details...</h3>
      </div>
    );
  }

  return (
    <div className="dashboard-container" style={{ maxWidth: '600px', marginTop: '4rem' }}>
      <div className="auth-card" style={{ width: '100%', maxWidth: 'none' }}>
        <div style={{ textAlign: 'center', marginBottom: '2rem' }}>
          <div style={{ display: 'inline-flex', alignItems: 'center', justifyContent: 'center', backgroundColor: 'rgba(37, 99, 235, 0.15)', borderRadius: '50%', padding: '1.25rem', marginBottom: '1rem' }}>
            <CheckCircle2 size={40} color="#2563eb" />
          </div>
          <h2 className="auth-title" style={{ marginBottom: '0.25rem' }}>Successfully Authenticated</h2>
          <p className="auth-subtitle">Stateless JWT Access Token Accepted by Server</p>
        </div>

        {error ? (
          <div className="alert-error">{error}</div>
        ) : profile ? (
          <div>
            <div style={{ borderTop: '1px solid #334155', borderBottom: '1px solid #334155', padding: '1.5rem 0', marginBottom: '2rem' }}>
              <div style={{ display: 'flex', justifyContent: 'between', marginBottom: '1rem' }}>
                <span style={{ color: '#94a3b8', width: '120px', display: 'inline-block' }}>User ID:</span>
                <span style={{ color: '#ffffff', fontWeight: 'bold' }}>{profile.id}</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'between', marginBottom: '1rem' }}>
                <span style={{ color: '#94a3b8', width: '120px', display: 'inline-block' }}>Email Address:</span>
                <span style={{ color: '#ffffff', fontWeight: 'bold' }}>{profile.email}</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'between', marginBottom: '1rem' }}>
                <span style={{ color: '#94a3b8', width: '120px', display: 'inline-block' }}>Access Role:</span>
                <span className="user-badge" style={{ verticalAlign: 'middle' }}>{profile.role}</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'between' }}>
                <span style={{ color: '#94a3b8', width: '120px', display: 'inline-block' }}>Created At:</span>
                <span style={{ color: '#ffffff' }}>{new Date(profile.created_at).toLocaleString()}</span>
              </div>
            </div>

            <button onClick={logout} className="btn-primary" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.5rem', backgroundColor: '#dc2626' }}>
              <LogOut size={18} /> Revoke Session & Log Out
            </button>
          </div>
        ) : null}
      </div>
    </div>
  );
};
