const API_BASE = import.meta.env.VITE_API_URL || '/api';

export function getStoredToken() {
  return localStorage.getItem('cybertrace_token');
}

export function setStoredSession(token, user) {
  if (token) localStorage.setItem('cybertrace_token', token);
  if (user) localStorage.setItem('cybertrace_user', JSON.stringify(user));
}

export function clearStoredSession() {
  localStorage.removeItem('cybertrace_token');
  localStorage.removeItem('cybertrace_user');
}

export function getStoredUser() {
  try {
    const raw = localStorage.getItem('cybertrace_user');
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

async function apiRequest(path, options = {}) {
  const token = getStoredToken();
  const headers = { ...(options.headers || {}) };

  if (!(options.body instanceof FormData) && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  if (response.status === 401 && !path.startsWith('/login') && !path.startsWith('/register')) {
    clearStoredSession();
    window.dispatchEvent(new Event('cybertrace:unauthorized'));
  }

  const contentType = response.headers.get('content-type') || '';
  const data = contentType.includes('application/json')
    ? await response.json()
    : await response.text();

  if (!response.ok) {
    const msg = typeof data === 'object' && data?.error ? data.error : 'Request failed';
    throw new Error(msg);
  }
  return data;
}

export const api = {
  // Auth
  register: (payload) => apiRequest('/register', { method: 'POST', body: JSON.stringify(payload) }),
  login: (payload) => apiRequest('/login', { method: 'POST', body: JSON.stringify(payload) }),
  logout: () => apiRequest('/logout', { method: 'POST' }),
  getMe: () => apiRequest('/me'),

  // Dashboard & Investigations
  getDashboardStats: () => apiRequest('/dashboard/stats'),
  listInvestigations: () => apiRequest('/investigations'),
  createInvestigation: (payload) =>
    apiRequest('/investigations', { method: 'POST', body: JSON.stringify(payload) }),
  getInvestigation: (id) => apiRequest(`/investigations/${id}`),
  createDemoInvestigation: (dataset = 'ssh') =>
    apiRequest('/investigations/demo', { method: 'POST', body: JSON.stringify({ dataset }) }),

  // Evidence
  uploadEvidence: (investigationId, file) => {
    const formData = new FormData();
    formData.append('investigation_id', String(investigationId));
    formData.append('file', file);
    return apiRequest('/evidence/upload', { method: 'POST', body: formData });
  },
  listEvidence: (investigationId) =>
    apiRequest(investigationId ? `/evidence?investigation_id=${investigationId}` : '/evidence'),
  getEvidenceDetail: (evidenceId) => apiRequest(`/evidence/${evidenceId}`),

  // Analysis & Reconstruction
  analyzeEvidence: (evidenceId) => apiRequest(`/analyze/${evidenceId}`, { method: 'POST' }),
  getAnalysis: (investigationId) => apiRequest(`/analysis/${investigationId}`),
  getTimeline: (investigationId) => apiRequest(`/timeline/${investigationId}`),
  getAttackGraph: (investigationId) => apiRequest(`/attack-graph/${investigationId}`),

  // Reports
  listReports: (investigationId) => apiRequest(`/reports?investigation_id=${investigationId}`),
  generateReport: (investigationId) =>
    apiRequest('/reports/generate', {
      method: 'POST',
      body: JSON.stringify({ investigation_id: investigationId }),
    }),
  downloadReportPdf: async (reportId, filename) => {
    const token = getStoredToken();
    const res = await fetch(`${API_BASE}/reports/${reportId}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      throw new Error('Failed to download forensic PDF report.');
    }
    const blob = await res.blob();
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename || `CyberTrace_Report_${reportId}.pdf`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.URL.revokeObjectURL(url);
  },

  // AI Assistant
  chatAssistant: (investigationId, question) =>
    apiRequest('/assistant/chat', {
      method: 'POST',
      body: JSON.stringify({ investigation_id: investigationId, question }),
    }),

  // Audit Logs
  listAuditLogs: (investigationId) =>
    apiRequest(investigationId ? `/audit-logs?investigation_id=${investigationId}` : '/audit-logs'),
};
