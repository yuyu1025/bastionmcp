import { useState } from "preact/hooks";
import { api } from "../api";

interface Props {
  onLoggedIn: () => void;
}

export function LoginView({ onLoggedIn }: Props) {
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: Event) => {
    e.preventDefault();
    if (!password) return;
    setLoading(true);
    setError(null);
    try {
      await api.login(password);
      onLoggedIn();
    } catch (err) {
      setError(err instanceof Error ? err.message : "登录失败");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div class="min-h-dvh flex items-center justify-center px-4 bg-slate-50 dark:bg-[#0b0f17]">
      <div class="w-full max-w-sm rounded-2xl border border-slate-200/80 dark:border-slate-800 bg-white dark:bg-[#111827] p-6 shadow-xl shadow-slate-900/5 dark:shadow-black/40">
        <div class="flex items-center gap-3 mb-6">
          <div class="w-10 h-10 rounded-xl bg-indigo-500/15 border border-indigo-500/30 flex items-center justify-center">
            <img src="/icon.svg" alt="BastionMCP" class="w-7 h-7" />
          </div>
          <div>
            <h1 class="text-lg font-semibold tracking-tight">BastionMCP</h1>
            <p class="text-xs text-slate-500 dark:text-slate-400">
              AI-Native 多机云堡垒机审批台
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} class="space-y-4">
          <div>
            <label class="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5">
              管理员密码
            </label>
            <input
              type="password"
              value={password}
              onInput={(e) => setPassword((e.target as HTMLInputElement).value)}
              placeholder="输入控制面登录密码"
              autoFocus
              class="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0b0f17] px-3.5 py-2.5 text-sm outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/20 transition"
            />
          </div>

          {error && (
            <div class="rounded-xl bg-rose-500/10 border border-rose-500/30 px-3 py-2 text-xs text-rose-600 dark:text-rose-400">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading || !password}
            class="w-full rounded-xl bg-indigo-600 hover:bg-indigo-500 active:scale-[0.99] disabled:opacity-50 text-white font-medium text-sm py-2.5 transition cursor-pointer"
          >
            {loading ? "验证中..." : "进入审批台"}
          </button>
        </form>
      </div>
    </div>
  );
}
