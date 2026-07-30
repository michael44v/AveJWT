import React, { createContext, useContext, useState, useEffect } from 'react';
import axios from 'axios';

const AuthContext = createContext(null);

// Configure root backend API address
const API_BASE_URL = 'http://localhost:8000/backend/endpoints';

export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(() => {
    const savedUser = localStorage.getItem('user');
    return savedUser ? JSON.parse(savedUser) : null;
  });
  const [accessToken, setAccessToken] = useState(() => localStorage.getItem('access_token'));
  const [loading, setLoading] = useState(true);

  // Synchronize axios defaults with currently active access token
  useEffect(() => {
    if (accessToken) {
      axios.defaults.headers.common['Authorization'] = `Bearer ${accessToken}`;
      localStorage.setItem('access_token', accessToken);
    } else {
      delete axios.defaults.headers.common['Authorization'];
      localStorage.removeItem('access_token');
    }
  }, [accessToken]);

  useEffect(() => {
    if (user) {
      localStorage.setItem('user', JSON.stringify(user));
    } else {
      localStorage.removeItem('user');
    }
    setLoading(false);
  }, [user]);

  // Set up custom Axios Interceptor for 401 handling & Refresh Rotation pipeline
  useEffect(() => {
    const responseInterceptor = axios.interceptors.response.use(
      (response) => response,
      async (error) => {
        const originalRequest = error.config;

        // Check if error is 401 and hasn't been retried yet
        if (error.response && error.response.status === 401 && !originalRequest._retry) {
          originalRequest._retry = true;

          try {
            // Silently call /refresh.php with credentials enabled to include HttpOnly cookies
            const response = await axios.post(`${API_BASE_URL}/refresh.php`, {}, { withCredentials: true });
            const newAccessToken = response.data.access_token;

            // Set new token in state & local storage
            setAccessToken(newAccessToken);

            // Update original request auth headers
            originalRequest.headers['Authorization'] = `Bearer ${newAccessToken}`;

            // Retry the original request
            return axios(originalRequest);
          } catch (refreshError) {
            // Refresh failed (or reuse detected/expired), log user out entirely
            logout();
            return Promise.reject(refreshError);
          }
        }

        return Promise.reject(error);
      }
    );

    return () => {
      axios.interceptors.response.eject(responseInterceptor);
    };
  }, [accessToken]);

  const login = async (email, password) => {
    try {
      const response = await axios.post(`${API_BASE_URL}/login.php`, { email, password }, { withCredentials: true });
      const { access_token, user: loggedUser } = response.data;
      setAccessToken(access_token);
      setUser(loggedUser);
      return { success: true };
    } catch (error) {
      const errorMsg = error.response?.data?.error || 'Login failed';
      const lockedUntil = error.response?.data?.locked_until || null;
      return { success: false, error: errorMsg, lockedUntil };
    }
  };

  const register = async (email, password) => {
    try {
      await axios.post(`${API_BASE_URL}/register.php`, { email, password });
      return { success: true };
    } catch (error) {
      const errorMsg = error.response?.data?.error || 'Registration failed';
      return { success: false, error: errorMsg };
    }
  };

  const logout = async () => {
    try {
      await axios.post(`${API_BASE_URL}/logout.php`, {}, { withCredentials: true });
    } catch (e) {
      console.warn("Logout endpoint call failed", e);
    } finally {
      // Clear all state regardless
      setAccessToken(null);
      setUser(null);
    }
  };

  return (
    <AuthContext.Provider value={{ user, accessToken, loading, login, register, logout, API_BASE_URL }}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => useContext(AuthContext);
