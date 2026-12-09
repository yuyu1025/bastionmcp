import { useCallback, useEffect, useState } from "preact/hooks";
import {
  api,
  arrayBufferToBase64Url,
  urlBase64ToUint8Array,
  type ApprovalMode,
  type ApprovalTicket,
  type AuditLogEntry,
  type HostSummary,
  type HubEvent,
} from "./api";
import { LoginView } from "./components/LoginView";
import { ApprovalsTab } from "./components/ApprovalsTab";
import { HostsTab } from "./components/HostsTab";
import { AuditTab } from "./components/AuditTab";

type Tab = "approvals" | "hosts" | "audit";

export function App() {
  const [authChecked, setAuthChecked] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  const [webPushEnabled, setWebPushEnabled] = useState(false);
  const [graceWindowMins, setGraceWindowMins] = useState(15);
  const [pushSubscribed, setPushSubscribed] = useState(false);
  const [sseConnected, setSseConnected] = useState(false);

  const [tab, setTab] = useState<Tab>("approvals");
  const [tickets, setTickets] = useState<ApprovalTicket[]>([]);
  const [hosts, setHosts] = useState<HostSummary[]>([]);
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [hostFilter, setHostFilter] = useState("");
  const [decisionFilter, setDecisionFilter] = useState("");
  const [highlightTicketId, setHighlightTicketId] = useState<string | null>(() => {
    const sp = new URLSearchParams(window.location.search);
    return sp.get("ticket");
  });
  const [toast, setToast] = useState<string | null>(null);
  const [dark, setDark] = useState(() => {
    const saved = localStorage.getItem("bastion_theme");
    if (saved) return saved === "dark";
    return window.matchMedia("(prefers-color-scheme: dark)").matches;
  });

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3200);
  }, []);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem("bastion_theme", dark ? "dark" : "light");
  }, [dark]);

  const loadAll = useCallback(async () => {
    const [approvalsRes, hostsRes, auditRes] = await Promise.all([
      api.listApprovals(),
      api.listHosts(),
      api.listAudit({ host_id: hostFilter, decision: decisionFilter }),
    ]);
    setTickets(approvalsRes.tickets);
    setHosts(hostsRes.hosts);
    setLogs(auditRes.logs);
  }, [hostFilter, decisionFilter]);

  const checkAuth = useCallback(async () => {
    try {
      const me = await api.me();
      setAuthenticated(me.authenticated);
      setWebPushEnabled(me.web_push_enabled);
      setGraceWindowMins(me.grace_window_mins);
    } finally {
      setAuthChecked(true);
    }
  }, []);

  useEffect(() => {
    checkAuth();
  }, [checkAuth]);

  // Register Service Worker & detect existing push subscription
  useEffect(() => {
    if (!("serviceWorker" in navigator)) return;
    navigator.serviceWorker
      .register("/sw.js")
      .then(async (reg) => {
        const sub = await reg.pushManager?.getSubscription();
        setPushSubscribed(Boolean(sub));
      })
      .catch(() => {});

    const onMessage = (event: MessageEvent) => {
      if (event.data?.type === "OPEN_TICKET" && event.data.ticket_id) {
        setHighlightTicketId(event.data.ticket_id);
        setTab("approvals");
      }
    };
    navigator.serviceWorker.addEventListener("message", onMessage);
    return () => navigator.serviceWorker.removeEventListener("message", onMessage);
  }, []);

  // Load initial data + subscribe to SSE stream when authenticated
  useEffect(() => {
    if (!authenticated) return;
    loadAll().catch((e) => showToast(`加载失败: ${e.message}`));

    const es = new EventSource("/api/events");
    es.onopen = () => setSseConnected(true);
    es.onerror = () => setSseConnected(false);
    es.addEventListener("hub", (ev) => {
      try {
        const payload: HubEvent = JSON.parse((ev as MessageEvent).data);
        if (payload.type === "ticket_created") {
          setTickets((prev) => [
            payload.ticket,
            ...prev.filter((t) => t.id !== payload.ticket.id),
          ]);
        } else if (payload.type === "ticket_updated") {
          setTickets((prev) =>
            prev.map((t) => (t.id === payload.ticket.id ? payload.ticket : t))
          );
        } else if (payload.type === "ticket_expired") {
          setTickets((prev) =>
            prev.map((t) =>
              t.id === payload.ticket_id ? { ...t, status: "expired" } : t
            )
          );
        } else if (payload.type === "host_mode_changed") {
          setHosts((prev) =>
            prev.map((h) =>
              h.id === payload.host_id
                ? { ...h, approval_mode: payload.approval_mode }
                : h
            )
          );
        } else if (payload.type === "audit_recorded") {
          setLogs((prev) => [payload.entry, ...prev.slice(0, 199)]);
        }
      } catch {
        // ignore malformed event
      }
    });

    return () => {
      es.close();
      setSseConnected(false);
    };
  }, [authenticated, loadAll, showToast]);

  const togglePush = async () => {
    if (!("serviceWorker" in navigator) || !("PushManager" in window)) {
      showToast("当前浏览器不支持 Web Push（iOS 需先添加到主屏幕）");
      return;
    }
    try {
      const reg = await navigator.serviceWorker.ready;
      const existing = await reg.pushManager.getSubscription();
      if (existing) {
        await api.unsubscribePush(existing.endpoint);
        await existing.unsubscribe();
        setPushSubscribed(false);
        showToast("已关闭系统通知推送");
        return;
      }

      const keyResp = await api.getVapidPublicKey();
      if (!keyResp.enabled || !keyResp.public_key) {
        showToast("服务端尚未配置 VAPID 密钥（运行 bastion-mcp gen-vapid）");
        return;
      }

      const perm = await Notification.requestPermission();
      if (perm !== "granted") {
        showToast("未获得通知权限");
        return;
      }

      const sub = await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: urlBase64ToUint8Array(keyResp.public_key) as BufferSource,
      });

      await api.subscribePush({
        endpoint: sub.endpoint,
        p256dh: arrayBufferToBase64Url(sub.getKey("p256dh")),
        auth: arrayBufferToBase64Url(sub.getKey("auth")),
      });
      setPushSubscribed(true);
      showToast("已开启锁屏审批通知");
    } catch (err) {
      showToast(`推送配置失败: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  if (!authChecked) {
    return (
      <div class="min-h-dvh flex items-center justify-center text-sm text-slate-400">
        正在连接 BastionMCP...
      </div>
    );
  }

  if (!authenticated) {
    return (
      <LoginView
        onLoggedIn={() => {
          setAuthenticated(true);
          checkAuth();
        }}
      />
    );
  }

  const pendingCount = tickets.filter((t) => t.status === "pending").length;

  return (
    <div class="min-h-dvh flex flex-col max-w-2xl mx-auto">
      {/* Top compact header */}
      <header class="sticky top-0 z-20 backdrop-blur-md bg-slate-50/85 dark:bg-[#0b0f17]/85 border-b border-slate-200/70 dark:border-slate-800/80 px-4 py-3 flex items-center justify-between gap-2">
        <div class="flex items-center gap-2.5">
          <img src="/icon.svg" alt="BastionMCP" class="w-7 h-7 rounded-lg" />
          <div>
            <div class="text-sm font-semibold leading-tight">BastionMCP</div>
            <div class="flex items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
              <span
                class={`w-1.5 h-1.5 rounded-full ${
                  sseConnected ? "bg-emerald-500" : "bg-amber-500 animate-pulse"
                }`}
              />
              {sseConnected ? "SSE 实时连接" : "重连中..."}
            </div>
          </div>
        </div>

        <div class="flex items-center gap-1.5">
          {webPushEnabled && (
            <button
              onClick={togglePush}
              class={`px-2.5 py-1.5 rounded-xl text-xs font-medium border transition cursor-pointer ${
                pushSubscribed
                  ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30"
                  : "bg-indigo-500/15 text-indigo-600 dark:text-indigo-300 border-indigo-500/30"
              }`}
            >
              {pushSubscribed ? "通知已开" : "开启通知"}
            </button>
          )}
          <button
            onClick={() => setDark((d) => !d)}
            class="px-2.5 py-1.5 rounded-xl text-xs border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-200/60 dark:hover:bg-slate-800 transition cursor-pointer"
            title="切换明暗主题"
          >
            {dark ? "浅色" : "暗色"}
          </button>
          <button
            onClick={async () => {
              await api.logout();
              setAuthenticated(false);
            }}
            class="px-2.5 py-1.5 rounded-xl text-xs border border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 hover:text-rose-500 transition cursor-pointer"
          >
            退出
          </button>
        </div>
      </header>

      {/* Main content */}
      <main class="flex-1 px-4 py-4 pb-24">
        {tab === "approvals" && (
          <ApprovalsTab
            tickets={tickets}
            hosts={hosts}
            graceWindowMins={graceWindowMins}
            highlightTicketId={highlightTicketId}
            onApprove={async (id, trust15m) => {
              try {
                const res = await api.approveTicket(id, trust15m);
                setTickets((prev) =>
                  prev.map((t) => (t.id === id ? res.ticket : t))
                );
                showToast(trust15m ? "已批准并开启 15 分钟同类免审" : "已批准，后台执行中");
              } catch (e) {
                showToast(`操作失败: ${e instanceof Error ? e.message : String(e)}`);
              }
            }}
            onReject={async (id) => {
              try {
                const res = await api.rejectTicket(id);
                setTickets((prev) =>
                  prev.map((t) => (t.id === id ? res.ticket : t))
                );
                showToast("已拒绝该命令");
              } catch (e) {
                showToast(`操作失败: ${e instanceof Error ? e.message : String(e)}`);
              }
            }}
          />
        )}

        {tab === "hosts" && (
          <HostsTab
            hosts={hosts}
            onRefresh={async () => {
              const res = await api.listHosts();
              setHosts(res.hosts);
              showToast("主机状态已刷新");
            }}
            onChangeMode={async (hostId, mode: ApprovalMode) => {
              await api.setHostMode(hostId, mode);
              setHosts((prev) =>
                prev.map((h) => (h.id === hostId ? { ...h, approval_mode: mode } : h))
              );
              showToast(`${hostId} 已切换为 ${mode}`);
            }}
            onResetSession={async (hostId) => {
              try {
                const res = await api.resetHostSession(hostId);
                showToast(`${hostId} 会话已重置 (cwd: ${res.cwd})`);
                const refreshed = await api.listHosts();
                setHosts(refreshed.hosts);
              } catch (e) {
                showToast(`重置失败: ${e instanceof Error ? e.message : String(e)}`);
              }
            }}
          />
        )}

        {tab === "audit" && (
          <AuditTab
            logs={logs}
            hosts={hosts}
            hostFilter={hostFilter}
            decisionFilter={decisionFilter}
            onFilterChange={async (h, d) => {
              setHostFilter(h);
              setDecisionFilter(d);
              const res = await api.listAudit({ host_id: h, decision: d });
              setLogs(res.logs);
            }}
          />
        )}
      </main>

      {/* Toast */}
      {toast && (
        <div class="fixed bottom-20 left-1/2 -translate-x-1/2 z-40 px-4 py-2 rounded-full bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 text-xs font-medium shadow-lg">
          {toast}
        </div>
      )}

      {/* Bottom mobile-first navigation bar */}
      <nav class="fixed bottom-0 inset-x-0 z-30 border-t border-slate-200/80 dark:border-slate-800/90 bg-white/90 dark:bg-[#0f1523]/90 backdrop-blur-md safe-bottom">
        <div class="max-w-2xl mx-auto grid grid-cols-3 px-3 pt-2">
          {(
            [
              { id: "approvals", label: "审批", badge: pendingCount },
              { id: "hosts", label: "节点", badge: 0 },
              { id: "audit", label: "审计", badge: 0 },
            ] as const
          ).map((item) => {
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setTab(item.id)}
                class={`relative py-2 rounded-xl text-xs font-semibold transition cursor-pointer ${
                  active
                    ? "text-indigo-600 dark:text-indigo-400 bg-indigo-500/10"
                    : "text-slate-500 dark:text-slate-400"
                }`}
              >
                <span>{item.label}</span>
                {item.badge > 0 && (
                  <span class="ml-1.5 inline-flex items-center justify-center min-w-5 h-5 px-1.5 text-[11px] font-bold rounded-full bg-rose-500 text-white">
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </nav>
    </div>
  );
}
