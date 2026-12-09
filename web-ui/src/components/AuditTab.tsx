import { useState } from "preact/hooks";
import type { AuditLogEntry, HostSummary } from "../api";

interface Props {
  logs: AuditLogEntry[];
  hosts: HostSummary[];
  hostFilter: string;
  decisionFilter: string;
  onFilterChange: (hostId: string, decision: string) => void;
}

const DECISION_BADGE: Record<string, { label: string; cls: string }> = {
  auto_approved: {
    label: "自动放行",
    cls: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
  },
  grace_approved: {
    label: "15m免审",
    cls: "bg-indigo-500/15 text-indigo-600 dark:text-indigo-400",
  },
  human_approved: {
    label: "人工批准",
    cls: "bg-sky-500/15 text-sky-600 dark:text-sky-400",
  },
  human_approved_failed: {
    label: "批准失败",
    cls: "bg-rose-500/15 text-rose-600 dark:text-rose-400",
  },
  human_rejected: {
    label: "人工拒绝",
    cls: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
  },
  denied: {
    label: "策略拦截",
    cls: "bg-rose-500/15 text-rose-600 dark:text-rose-400",
  },
};

export function AuditTab({
  logs,
  hosts,
  hostFilter,
  decisionFilter,
  onFilterChange,
}: Props) {
  const [expandedId, setExpandedId] = useState<number | null>(null);

  return (
    <div class="space-y-3">
      <div class="grid grid-cols-2 gap-2">
        <select
          value={hostFilter}
          onChange={(e) =>
            onFilterChange((e.target as HTMLSelectElement).value, decisionFilter)
          }
          class="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] px-3 py-2 text-xs outline-none"
        >
          <option value="">全部主机</option>
          {hosts.map((h) => (
            <option key={h.id} value={h.id}>
              {h.id} ({h.env})
            </option>
          ))}
        </select>

        <select
          value={decisionFilter}
          onChange={(e) =>
            onFilterChange(hostFilter, (e.target as HTMLSelectElement).value)
          }
          class="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] px-3 py-2 text-xs outline-none"
        >
          <option value="">全部决策</option>
          <option value="auto_approved">自动放行</option>
          <option value="grace_approved">15m 免审</option>
          <option value="human_approved">人工批准</option>
          <option value="human_rejected">人工拒绝</option>
          <option value="denied">策略拦截</option>
        </select>
      </div>

      {logs.length === 0 ? (
        <div class="rounded-2xl border border-dashed border-slate-300 dark:border-slate-800 px-6 py-10 text-center text-xs text-slate-400">
          暂无匹配的审计日志
        </div>
      ) : (
        <div class="space-y-2">
          {logs.map((entry) => {
            const badge = DECISION_BADGE[entry.decision] || {
              label: entry.decision,
              cls: "bg-slate-500/15 text-slate-400",
            };
            const isOpen = expandedId === entry.id;
            return (
              <div
                key={entry.id}
                class="rounded-xl border border-slate-200/80 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden"
              >
                <button
                  onClick={() => setExpandedId(isOpen ? null : entry.id)}
                  class="w-full text-left px-3.5 py-2.5 flex items-center justify-between gap-2 hover:bg-slate-50 dark:hover:bg-slate-800/40 transition cursor-pointer"
                >
                  <div class="min-w-0 flex-1 space-y-1">
                    <div class="flex flex-wrap items-center gap-1.5 text-[11px]">
                      <span class={`px-1.5 py-0.5 rounded font-medium ${badge.cls}`}>
                        {badge.label}
                      </span>
                      <span class="font-semibold text-slate-700 dark:text-slate-200">
                        {entry.host_id}
                      </span>
                      <span class="text-slate-400">T{entry.risk_tier}</span>
                      {entry.exit_code !== null && (
                        <span
                          class={`font-mono ${
                            entry.exit_code === 0 ? "text-emerald-500" : "text-rose-500"
                          }`}
                        >
                          rc={entry.exit_code}
                        </span>
                      )}
                      <span class="font-mono text-slate-400">{entry.duration_ms}ms</span>
                    </div>
                    <div class="font-mono text-xs text-slate-600 dark:text-slate-300 truncate">
                      $ {entry.command}
                    </div>
                  </div>
                  <span class="text-[11px] text-slate-400 shrink-0 tabular-nums">
                    {new Date(entry.created_at).toLocaleTimeString()}
                  </span>
                </button>

                {isOpen && (
                  <div class="px-3.5 pb-3 pt-2 border-t border-slate-100 dark:border-slate-800 space-y-2 text-xs">
                    <pre class="rounded-lg bg-slate-900 dark:bg-black/70 text-emerald-300 p-2.5 overflow-x-auto text-[11px] whitespace-pre-wrap break-all">
                      <code>$ {entry.command}</code>
                    </pre>
                    {entry.output_preview && (
                      <pre class="rounded-lg bg-slate-100 dark:bg-[#0b0f17] text-slate-700 dark:text-slate-300 p-2.5 overflow-x-auto max-h-60 text-[11px] whitespace-pre-wrap">
                        <code>{entry.output_preview}</code>
                      </pre>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
