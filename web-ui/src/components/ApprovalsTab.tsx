import { useEffect, useState } from "preact/hooks";
import type { ApprovalTicket, HostSummary } from "../api";

interface Props {
  tickets: ApprovalTicket[];
  hosts: HostSummary[];
  graceWindowMins: number;
  highlightTicketId: string | null;
  onApprove: (id: string, trust15m: boolean) => Promise<void>;
  onReject: (id: string) => Promise<void>;
}

const STATUS_STYLE: Record<string, { label: string; cls: string }> = {
  pending: {
    label: "待审批",
    cls: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30",
  },
  approved: {
    label: "已批准",
    cls: "bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/30",
  },
  running: {
    label: "执行中",
    cls: "bg-indigo-500/15 text-indigo-600 dark:text-indigo-400 border-indigo-500/30",
  },
  completed: {
    label: "已完成",
    cls: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
  },
  failed: {
    label: "执行失败",
    cls: "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30",
  },
  rejected: {
    label: "已拒绝",
    cls: "bg-slate-500/15 text-slate-600 dark:text-slate-400 border-slate-500/30",
  },
  expired: {
    label: "已过期",
    cls: "bg-slate-500/15 text-slate-500 dark:text-slate-400 border-slate-500/30",
  },
};

const ENV_BADGE: Record<string, string> = {
  prod: "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30",
  staging: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30",
  dev: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
};

export function ApprovalsTab({
  tickets,
  hosts,
  graceWindowMins,
  highlightTicketId,
  onApprove,
  onReject,
}: Props) {
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [busyId, setBusyId] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const hostMap = new Map(hosts.map((h) => [h.id, h]));
  const pending = tickets.filter((t) => t.status === "pending");
  const history = tickets.filter((t) => t.status !== "pending");

  const runAction = async (id: string, fn: () => Promise<void>) => {
    setBusyId(id);
    try {
      await fn();
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div class="space-y-5">
      {/* Pending Queue */}
      <section class="space-y-3">
        <div class="flex items-center justify-between px-1">
          <h2 class="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            待处理工单 ({pending.length})
          </h2>
        </div>

        {pending.length === 0 ? (
          <div class="rounded-2xl border border-dashed border-slate-300 dark:border-slate-800 bg-white/60 dark:bg-[#111827]/60 px-6 py-10 text-center">
            <div class="text-sm font-medium text-slate-600 dark:text-slate-300">
              当前没有待审批命令
            </div>
            <p class="text-xs text-slate-400 dark:text-slate-500 mt-1">
              当 AI Agent 请求写操作或变更生产主机时，审批卡片将实时置顶显示
            </p>
          </div>
        ) : (
          pending.map((ticket) => {
            const host = hostMap.get(ticket.host_id);
            const created = new Date(ticket.created_at).getTime();
            const expires = new Date(ticket.expires_at).getTime();
            const totalMs = Math.max(1, expires - created);
            const remainMs = Math.max(0, expires - nowMs);
            const remainSecs = Math.ceil(remainMs / 1000);
            const pct = Math.min(100, Math.max(0, (remainMs / totalMs) * 100));
            const isHighlighted = highlightTicketId === ticket.id;
            const isBusy = busyId === ticket.id;

            return (
              <div
                key={ticket.id}
                class={`rounded-2xl border bg-white dark:bg-[#111827] overflow-hidden shadow-lg shadow-slate-900/5 dark:shadow-black/30 transition ${
                  isHighlighted
                    ? "border-indigo-500 ring-2 ring-indigo-500/30"
                    : "border-amber-400/50 dark:border-amber-500/35"
                }`}
              >
                {/* Countdown progress strip */}
                <div class="h-1 bg-slate-100 dark:bg-slate-800">
                  <div
                    class={`h-full transition-all duration-1000 ${
                      remainSecs < 30 ? "bg-rose-500" : "bg-amber-500"
                    }`}
                    style={{ width: `${pct}%` }}
                  />
                </div>

                <div class="p-4 space-y-3">
                  {/* Top metadata row */}
                  <div class="flex flex-wrap items-center justify-between gap-2">
                    <div class="flex items-center gap-2 min-w-0">
                      <span
                        class={`px-2 py-0.5 text-[11px] font-bold uppercase rounded-md border ${
                          ENV_BADGE[host?.env || "prod"]
                        }`}
                      >
                        {host?.env || "HOST"}
                      </span>
                      <span class="font-semibold text-sm truncate">
                        {ticket.host_id}
                      </span>
                      <span class="px-1.5 py-0.5 text-[11px] font-medium rounded-md bg-orange-500/15 text-orange-600 dark:text-orange-400 border border-orange-500/30">
                        Tier-{ticket.risk_tier}
                      </span>
                    </div>
                    <span
                      class={`text-xs font-mono tabular-nums ${
                        remainSecs < 30
                          ? "text-rose-500 font-semibold"
                          : "text-slate-500 dark:text-slate-400"
                      }`}
                    >
                      {remainSecs}s 后过期
                    </span>
                  </div>

                  {/* Working directory & reason */}
                  <div class="text-xs text-slate-500 dark:text-slate-400 flex items-center gap-1.5 font-mono truncate">
                    <span class="text-slate-400">cwd:</span>
                    <span class="truncate">{ticket.cwd}</span>
                  </div>

                  <div class="rounded-xl bg-slate-50 dark:bg-[#0b0f17] border border-slate-200/80 dark:border-slate-800 px-3 py-2 text-xs text-slate-700 dark:text-slate-200 leading-relaxed">
                    <span class="text-slate-400 dark:text-slate-500 mr-1.5">目的:</span>
                    {ticket.reason}
                  </div>

                  {/* Full command */}
                  <pre class="rounded-xl bg-slate-900 dark:bg-black/70 text-emerald-300 border border-slate-800 px-3.5 py-3 text-xs overflow-x-auto leading-relaxed whitespace-pre-wrap break-all">
                    <code>$ {ticket.command}</code>
                  </pre>

                  {/* Action Buttons (thumb-friendly) */}
                  <div class="grid grid-cols-2 gap-2.5 pt-1">
                    <button
                      disabled={isBusy || remainSecs === 0}
                      onClick={() => runAction(ticket.id, () => onReject(ticket.id))}
                      class="rounded-xl border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 text-rose-600 dark:text-rose-400 font-semibold text-sm py-3 active:scale-[0.98] disabled:opacity-40 transition cursor-pointer"
                    >
                      拒绝
                    </button>
                    <button
                      disabled={isBusy || remainSecs === 0}
                      onClick={() =>
                        runAction(ticket.id, () => onApprove(ticket.id, false))
                      }
                      class="rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white font-semibold text-sm py-3 active:scale-[0.98] disabled:opacity-40 transition cursor-pointer"
                    >
                      {isBusy ? "处理中..." : "仅批准本次"}
                    </button>
                  </div>

                  {ticket.trust_key && (
                    <button
                      disabled={isBusy || remainSecs === 0}
                      onClick={() =>
                        runAction(ticket.id, () => onApprove(ticket.id, true))
                      }
                      class="w-full rounded-xl border border-indigo-500/40 bg-indigo-500/10 hover:bg-indigo-500/20 text-indigo-600 dark:text-indigo-300 font-medium text-xs py-2.5 active:scale-[0.99] disabled:opacity-40 transition cursor-pointer"
                    >
                      批准并信任同类命令 {graceWindowMins} 分钟（范围:{" "}
                      <code class="font-mono">{ticket.trust_key}</code>）
                    </button>
                  )}
                </div>
              </div>
            );
          })
        )}
      </section>

      {/* Resolved History */}
      {history.length > 0 && (
        <section class="space-y-2.5">
          <h2 class="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 px-1">
            最近工单记录
          </h2>
          <div class="space-y-2">
            {history.slice(0, 25).map((ticket) => {
              const st = STATUS_STYLE[ticket.status] || STATUS_STYLE.failed;
              const isOpen = expandedId === ticket.id;
              return (
                <div
                  key={ticket.id}
                  class="rounded-xl border border-slate-200/80 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden"
                >
                  <button
                    onClick={() => setExpandedId(isOpen ? null : ticket.id)}
                    class="w-full text-left px-3.5 py-3 flex items-center justify-between gap-3 hover:bg-slate-50 dark:hover:bg-slate-800/40 transition cursor-pointer"
                  >
                    <div class="min-w-0 flex-1 space-y-1">
                      <div class="flex items-center gap-2 text-xs">
                        <span class={`px-1.5 py-0.5 rounded border text-[11px] font-medium ${st.cls}`}>
                          {st.label}
                        </span>
                        <span class="font-semibold text-slate-700 dark:text-slate-200">
                          {ticket.host_id}
                        </span>
                        {ticket.exit_code !== null && (
                          <span class="font-mono text-[11px] text-slate-400">
                            rc={ticket.exit_code}
                          </span>
                        )}
                      </div>
                      <div class="font-mono text-xs text-slate-600 dark:text-slate-300 truncate">
                        $ {ticket.command}
                      </div>
                    </div>
                    <span class="text-[11px] text-slate-400 shrink-0">
                      {new Date(ticket.created_at).toLocaleTimeString()}
                    </span>
                  </button>

                  {isOpen && (
                    <div class="px-3.5 pb-3.5 pt-1 border-t border-slate-100 dark:border-slate-800 space-y-2 text-xs">
                      <div class="text-slate-500 dark:text-slate-400">
                        工单号: <code class="font-mono">{ticket.id}</code> · 目的: {ticket.reason}
                      </div>
                      {ticket.error_message && (
                        <div class="rounded-lg bg-rose-500/10 border border-rose-500/30 p-2.5 text-rose-500 font-mono whitespace-pre-wrap">
                          {ticket.error_message}
                        </div>
                      )}
                      {ticket.output_redacted !== null && (
                        <pre class="rounded-lg bg-slate-900 dark:bg-black/70 text-slate-200 p-3 overflow-x-auto max-h-64 text-[11px] leading-relaxed">
                          <code>{ticket.output_redacted || "(无输出)"}</code>
                        </pre>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
}
