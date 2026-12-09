import { useState } from "preact/hooks";
import type { ApprovalMode, HostSummary } from "../api";

interface Props {
  hosts: HostSummary[];
  onRefresh: () => Promise<void>;
  onChangeMode: (hostId: string, mode: ApprovalMode) => Promise<void>;
  onResetSession: (hostId: string) => Promise<void>;
}

const MODES: { value: ApprovalMode; label: string; desc: string }[] = [
  { value: "suggest", label: "Suggest", desc: "仅只读放行" },
  { value: "auto-edit", label: "Auto-Edit", desc: "放行工作区写" },
  { value: "full-auto", label: "Full-Auto", desc: "全自动(禁Tier3)" },
];

export function HostsTab({
  hosts,
  onRefresh,
  onChangeMode,
  onResetSession,
}: Props) {
  const [busyHost, setBusyHost] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div class="space-y-3">
      <div class="flex items-center justify-between px-1">
        <h2 class="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
          纳管主机 ({hosts.length})
        </h2>
        <button
          onClick={handleRefresh}
          disabled={refreshing}
          class="text-xs font-medium text-indigo-600 dark:text-indigo-400 hover:underline disabled:opacity-50 cursor-pointer"
        >
          {refreshing ? "探测中..." : "刷新延迟"}
        </button>
      </div>

      {hosts.map((host) => {
        const isBusy = busyHost === host.id;
        return (
          <div
            key={host.id}
            class="rounded-2xl border border-slate-200/80 dark:border-slate-800 bg-white dark:bg-[#111827] p-4 space-y-3 shadow-sm"
          >
            <div class="flex items-start justify-between gap-3">
              <div class="min-w-0">
                <div class="flex items-center gap-2">
                  <span
                    class={`w-2 h-2 rounded-full shrink-0 ${
                      host.runtime.online ? "bg-emerald-500" : "bg-rose-500"
                    }`}
                  />
                  <span class="font-semibold text-sm truncate">{host.id}</span>
                  <span class="text-xs text-slate-500 dark:text-slate-400 truncate">
                    {host.name}
                  </span>
                </div>
                {host.description && (
                  <p class="text-xs text-slate-500 dark:text-slate-400 mt-1">
                    {host.description}
                  </p>
                )}
              </div>

              <div class="flex items-center gap-1.5 shrink-0">
                <span
                  class={`px-2 py-0.5 text-[11px] font-bold uppercase rounded-md border ${
                    host.env === "prod"
                      ? "bg-rose-500/15 text-rose-500 border-rose-500/30"
                      : host.env === "staging"
                        ? "bg-amber-500/15 text-amber-500 border-amber-500/30"
                        : "bg-emerald-500/15 text-emerald-500 border-emerald-500/30"
                  }`}
                >
                  {host.env}
                </span>
                <span class="text-xs font-mono text-slate-400">
                  {host.runtime.rtt_ms !== null ? `${host.runtime.rtt_ms}ms` : "offline"}
                </span>
              </div>
            </div>

            {/* Tags & runtime meta */}
            <div class="flex flex-wrap items-center gap-1.5 text-[11px]">
              {host.tags.map((tag) => (
                <span
                  key={tag}
                  class="px-2 py-0.5 rounded-md bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300"
                >
                  #{tag}
                </span>
              ))}
              <span class="font-mono text-slate-400 ml-auto truncate max-w-full">
                tmux:{host.tmux_session} · {host.runtime.cwd}
              </span>
            </div>

            {host.runtime.last_error && (
              <div class="rounded-lg bg-rose-500/10 border border-rose-500/20 px-2.5 py-1.5 text-[11px] text-rose-500 font-mono break-all">
                {host.runtime.last_error}
              </div>
            )}

            {/* Approval mode switcher */}
            <div class="grid grid-cols-3 gap-1.5 p-1 rounded-xl bg-slate-100 dark:bg-[#0b0f17] border border-slate-200/70 dark:border-slate-800">
              {MODES.map((m) => {
                const active = host.approval_mode === m.value;
                return (
                  <button
                    key={m.value}
                    disabled={isBusy}
                    onClick={async () => {
                      if (active) return;
                      setBusyHost(host.id);
                      try {
                        await onChangeMode(host.id, m.value);
                      } finally {
                        setBusyHost(null);
                      }
                    }}
                    class={`rounded-lg py-1.5 px-2 text-center transition cursor-pointer ${
                      active
                        ? m.value === "full-auto"
                          ? "bg-rose-600 text-white shadow-sm"
                          : "bg-indigo-600 text-white shadow-sm"
                        : "text-slate-600 dark:text-slate-400 hover:bg-white/60 dark:hover:bg-slate-800"
                    }`}
                  >
                    <div class="text-xs font-semibold">{m.label}</div>
                    <div
                      class={`text-[10px] ${
                        active ? "text-white/80" : "text-slate-400 dark:text-slate-500"
                      }`}
                    >
                      {m.desc}
                    </div>
                  </button>
                );
              })}
            </div>

            <div class="flex justify-end">
              <button
                disabled={isBusy}
                onClick={async () => {
                  setBusyHost(host.id);
                  try {
                    await onResetSession(host.id);
                  } finally {
                    setBusyHost(null);
                  }
                }}
                class="rounded-lg border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 transition cursor-pointer"
              >
                {isBusy ? "执行中..." : "重置 tmux 会话"}
              </button>
            </div>
          </div>
        );
      })}
    </div>
  );
}
