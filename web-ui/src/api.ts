export type TicketStatus =
  | "pending"
  | "approved"
  | "rejected"
  | "running"
  | "completed"
  | "failed"
  | "expired";

export type HostEnv = "prod" | "staging" | "dev";
export type ApprovalMode = "suggest" | "auto-edit" | "full-auto";

export interface ApprovalTicket {
  id: string;
  host_id: string;
  cwd: string;
  command: string;
  reason: string;
  risk_tier: number;
  trust_key: string | null;
  status: TicketStatus;
  exit_code: number | null;
  output_redacted: string | null;
  error_message: string | null;
  created_at: string;
  expires_at: string;
  resolved_at: string | null;
}

export interface HostRuntimeStatus {
  online: boolean;
  rtt_ms: number | null;
  cwd: string;
  last_error: string | null;
}

export interface HostSummary {
  id: string;
  name: string;
  env: HostEnv;
  tags: string[];
  description: string;
  approval_mode: ApprovalMode;
  default_approval_mode: ApprovalMode;
  tmux_session: string;
  runtime: HostRuntimeStatus;
}

export interface AuditLogEntry {
  id: number;
  ticket_id: string | null;
  host_id: string;
  command: string;
  risk_tier: number;
  decision: string;
  exit_code: number | null;
  duration_ms: number;
  output_preview: string | null;
  created_at: string;
}

export interface AuthState {
  authenticated: boolean;
  web_push_enabled: boolean;
  grace_window_mins: number;
}

export type HubEvent =
  | { type: "ticket_created"; ticket: ApprovalTicket }
  | { type: "ticket_updated"; ticket: ApprovalTicket }
  | { type: "ticket_expired"; ticket_id: string }
  | { type: "host_mode_changed"; host_id: string; approval_mode: ApprovalMode }
  | { type: "audit_recorded"; entry: AuditLogEntry };

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, {
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
    ...init,
  });
  if (resp.status === 204) {
    return undefined as unknown as T;
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.error || `HTTP ${resp.status}`);
  }
  return data as T;
}

export const api = {
  me: () => requestJson<AuthState>("/api/auth/me"),
  login: (password: string) =>
    requestJson<{ authenticated: boolean }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ password }),
    }),
  logout: () => requestJson<void>("/api/auth/logout", { method: "POST" }),
  listApprovals: () =>
    requestJson<{ tickets: ApprovalTicket[] }>("/api/approvals?limit=100"),
  approveTicket: (id: string, trust15m: boolean) =>
    requestJson<{ ticket: ApprovalTicket }>(`/api/approvals/${encodeURIComponent(id)}/approve`, {
      method: "POST",
      body: JSON.stringify({ trust_15m: trust15m }),
    }),
  rejectTicket: (id: string) =>
    requestJson<{ ticket: ApprovalTicket }>(`/api/approvals/${encodeURIComponent(id)}/reject`, {
      method: "POST",
    }),
  listHosts: () => requestJson<{ hosts: HostSummary[] }>("/api/hosts"),
  setHostMode: (id: string, approval_mode: ApprovalMode) =>
    requestJson<{ host_id: string; approval_mode: ApprovalMode }>(
      `/api/hosts/${encodeURIComponent(id)}/mode`,
      {
        method: "PATCH",
        body: JSON.stringify({ approval_mode }),
      }
    ),
  resetHostSession: (id: string) =>
    requestJson<{ host_id: string; cwd: string }>(
      `/api/hosts/${encodeURIComponent(id)}/reset`,
      { method: "POST" }
    ),
  listAudit: (params: { host_id?: string; decision?: string; limit?: number }) => {
    const sp = new URLSearchParams();
    if (params.host_id) sp.set("host_id", params.host_id);
    if (params.decision) sp.set("decision", params.decision);
    sp.set("limit", String(params.limit ?? 80));
    return requestJson<{ logs: AuditLogEntry[] }>(`/api/audit?${sp.toString()}`);
  },
  getVapidPublicKey: () =>
    requestJson<{ enabled: boolean; public_key: string | null }>(
      "/api/push/vapid-public-key"
    ),
  subscribePush: (payload: { endpoint: string; p256dh: string; auth: string }) =>
    requestJson<{ subscribed: boolean }>("/api/push/subscribe", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  unsubscribePush: (endpoint: string) =>
    requestJson<{ removed: boolean }>("/api/push/subscribe", {
      method: "DELETE",
      body: JSON.stringify({ endpoint }),
    }),
};

export function urlBase64ToUint8Array(base64String: string): Uint8Array {
  const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
  const rawData = window.atob(base64);
  const outputArray = new Uint8Array(rawData.length);
  for (let i = 0; i < rawData.length; ++i) {
    outputArray[i] = rawData.charCodeAt(i);
  }
  return outputArray;
}

export function arrayBufferToBase64Url(buf: ArrayBuffer | null): string {
  if (!buf) return "";
  const bytes = new Uint8Array(buf);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return window
    .btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}
