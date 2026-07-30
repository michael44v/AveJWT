import React, { useState, useEffect } from 'react';
import axios from 'axios';
import { useAuth } from './AuthContext';
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer
} from 'recharts';
import { Shield, AlertTriangle, Users, Lock, RefreshCw, HardDrive } from 'lucide-react';

export const AdminDashboard = () => {
  const { API_BASE_URL, logout } = useAuth();
  const [data, setData] = useState({ logs: [], lockouts: [], failed_logins_over_time: [] });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  // Poll server for live security data
  const fetchData = async () => {
    try {
      const response = await axios.get(`${API_BASE_URL}/security_events.php`, { withCredentials: true });
      setData(response.data);
      setError('');
    } catch (err) {
      console.error(err);
      setError('Failed to fetch security events. Make sure you are logged in as an admin.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    // Live update polling interval
    const interval = setInterval(fetchData, 5000);
    return () => clearInterval(interval);
  }, []);

  // Filter tables to isolate critical threats
  const threatEvents = data.logs.filter(log =>
    ['REFRESH_REUSE_DETECTED', 'TOKEN_ALG_MISMATCH', 'TOKEN_INVALID_SIGNATURE', 'ACCOUNT_LOCKOUT'].includes(log.event_type)
  );

  const getSeverityBadgeClass = (severity) => {
    switch (severity?.toUpperCase()) {
      case 'CRITICAL': return 'badge-critical';
      case 'WARNING': return 'badge-warning';
      default: return 'badge-info';
    }
  };

  if (loading) {
    return (
      <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '100vh' }}>
        <h2>Loading admin dashboard metrics...</h2>
      </div>
    );
  }

  return (
    <div className="dashboard-container">
      <header className="dashboard-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <h1 className="dashboard-title">Security Threat & Mitigation Dashboard</h1>
          <p className="dashboard-subtitle">Undergraduate Thesis Reference Implementation — Chapter 4 Live Monitor</p>
        </div>
        <button onClick={fetchData} className="btn-secondary" style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <RefreshCw size={16} /> Force Refresh
        </button>
      </header>

      {error && <div className="alert-error">{error}</div>}

      {/* Metric Cards row */}
      <div className="grid-cols-3">
        <div className="metric-card" style={{ borderLeft: '4px solid #ef4444' }}>
          <div className="metric-title" style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <AlertTriangle size={18} color="#ef4444" /> Reuse Detections / Forgeries
          </div>
          <div className="metric-value">
            {data.logs.filter(log => ['REFRESH_REUSE_DETECTED', 'TOKEN_ALG_MISMATCH'].includes(log.event_type)).length}
          </div>
        </div>

        <div className="metric-card" style={{ borderLeft: '4px solid #f59e0b' }}>
          <div className="metric-title" style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <Lock size={18} color="#f59e0b" /> Active Lockouts
          </div>
          <div className="metric-value">
            {data.lockouts.length}
          </div>
        </div>

        <div className="metric-card" style={{ borderLeft: '4px solid #3b82f6' }}>
          <div className="metric-title" style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <Shield size={18} color="#3b82f6" /> Total Logged Events
          </div>
          <div className="metric-value">
            {data.logs.length}
          </div>
        </div>
      </div>

      {/* Main Charts Area */}
      <div className="chart-card">
        <h3 className="card-title">Failed Login Attempts Over Time (Sliding Window Impact)</h3>
        {data.failed_logins_over_time.length === 0 ? (
          <p style={{ color: '#94a3b8', textAlign: 'center', padding: '2rem' }}>No failed login events captured yet.</p>
        ) : (
          <div style={{ width: '100%', height: 300 }}>
            <ResponsiveContainer>
              <AreaChart data={data.failed_logins_over_time} margin={{ top: 10, right: 30, left: 0, bottom: 0 }}>
                <defs>
                  <linearGradient id="colorCount" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.8}/>
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                <XAxis dataKey="time" stroke="#94a3b8" />
                <YAxis stroke="#94a3b8" />
                <Tooltip contentStyle={{ backgroundColor: '#1e293b', borderColor: '#334155', color: '#ffffff' }} />
                <Area type="monotone" dataKey="count" stroke="#ef4444" fillOpacity={1} fill="url(#colorCount)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      {/* Critical Threats Monitor: REUSE_DETECTED & ALG_MISMATCH */}
      <div className="chart-card">
        <h3 className="card-title" style={{ color: '#f87171', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Shield size={20} /> Live Cryptographic & Replay Attack Logs (Thesis Chapter 4 Evaluator)
        </h3>
        <div className="table-container">
          <table className="data-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Threat Event Type</th>
                <th>Severity</th>
                <th>IP Address</th>
                <th>Endpoint</th>
                <th>Context Details</th>
              </tr>
            </thead>
            <tbody>
              {threatEvents.length === 0 ? (
                <tr>
                  <td colSpan="6" style={{ textAlign: 'center', color: '#94a3b8', padding: '2rem' }}>
                    No cryptographic tampering or token replays detected in this session.
                  </td>
                </tr>
              ) : (
                threatEvents.map((log) => (
                  <tr key={log.id}>
                    <td>{new Date(log.created_at).toLocaleString()}</td>
                    <td>
                      <span style={{ fontWeight: 'bold', color: log.event_type.includes('REUSE') || log.event_type.includes('MISMATCH') ? '#f87171' : '#fbbf24' }}>
                        {log.event_type}
                      </span>
                    </td>
                    <td><span className={getSeverityBadgeClass(log.severity)}>{log.severity}</span></td>
                    <td>{log.ip_address}</td>
                    <td><code>{log.endpoint}</code></td>
                    <td><pre style={{ margin: 0, fontSize: '0.75rem', color: '#94a3b8' }}>{JSON.stringify(log.detail)}</pre></td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Active Lockouts Table */}
      <div className="chart-card">
        <h3 className="card-title" style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Lock size={18} /> Currently Locked Out IPs & Accounts (Sliding Window Status)
        </h3>
        <div className="table-container">
          <table className="data-table">
            <thead>
              <tr>
                <th>IP Address</th>
                <th>Account / Email</th>
                <th>Recent Failure Count</th>
                <th>Locked Until</th>
              </tr>
            </thead>
            <tbody>
              {data.lockouts.length === 0 ? (
                <tr>
                  <td colSpan="4" style={{ textAlign: 'center', color: '#94a3b8', padding: '2rem' }}>
                    All access systems fully nominal. No accounts or IPs locked out.
                  </td>
                </tr>
              ) : (
                data.lockouts.map((lockout) => (
                  <tr key={lockout.id}>
                    <td>{lockout.ip_address}</td>
                    <td>{lockout.account_identifier || 'N/A'}</td>
                    <td><strong style={{ color: '#ef4444' }}>{lockout.attempt_count}</strong> failed attempts</td>
                    <td><span className="badge-critical">{new Date(lockout.locked_until).toLocaleString()}</span></td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* General Event Logger */}
      <div className="chart-card">
        <h3 className="card-title" style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <HardDrive size={18} /> General System Security Logs
        </h3>
        <div className="table-container" style={{ maxHeight: '400px', overflowY: 'auto' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Event Type</th>
                <th>Severity</th>
                <th>IP Address</th>
                <th>User Agent</th>
                <th>Endpoint</th>
              </tr>
            </thead>
            <tbody>
              {data.logs.length === 0 ? (
                <tr>
                  <td colSpan="6" style={{ textAlign: 'center', color: '#94a3b8', padding: '2rem' }}>
                    No system log records present.
                  </td>
                </tr>
              ) : (
                data.logs.map((log) => (
                  <tr key={log.id}>
                    <td>{new Date(log.created_at).toLocaleString()}</td>
                    <td>{log.event_type}</td>
                    <td><span className={getSeverityBadgeClass(log.severity)}>{log.severity}</span></td>
                    <td>{log.ip_address}</td>
                    <td style={{ maxWidth: '200px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={log.user_agent}>
                      {log.user_agent || 'Unknown'}
                    </td>
                    <td><code>{log.endpoint}</code></td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
