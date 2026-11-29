import { lazy, Suspense, useState } from "react";
import { Link, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import ChatView from "./components/ChatView";
import { useAuth } from "./components/AuthContext";
import LoginPage, { ForcePasswordChange } from "./components/LoginPage";
import { HelpMenu } from "./components/HelpMenu";
import { CommandPalette } from "./components/CommandPalette";
import { RecentItemTracker } from "./components/RecentItems";
import { WelcomeModal } from "./components/WelcomeModal";
import { ContextDocumentationHelp } from "./components/ContextDocumentationHelp";
import { APP_VERSION, APP_VERSION_DISPLAY } from "./version";
import { api } from "./api";
import { NoAccessScreen } from "./components/NoAccessScreen";
import { TokenStatusPill } from "./components/TokenStatusPill";
import { UserMenu } from "./components/UserMenu";
import { adminRequirement } from "./components/routeAccess";
import { canAccess, hasEffectiveAccess } from "./utils/accessControl";

const FreshStartModal = lazy(() => import("./components/FreshStartModal"));

// Friendly labels for the active AI provider shown in the top bar.
const PROVIDER_LABELS: Record<string, string> = {
  openai: "OpenAI",
  openai_eu: "OpenAI (EU)",
  azure_openai: "Azure OpenAI",
  azure_foundry: "Azure Foundry",
  github: "GitHub Models",
  github_copilot: "GitHub Copilot",
  chatgpt: "ChatGPT OAuth",
  claude: "Claude API",
  claude_oauth: "Claude OAuth",
  gemini: "Google Gemini",
  grok: "Grok (xAI)",
  mistral: "Mistral",
  openrouter: "OpenRouter",
  ollama: "Ollama (local)",
  lmstudio: "LM Studio (local)",
};

export default function App() {
  const { user, loading, logout, refresh, has } = useAuth();
  const location = useLocation();
  const [freshStartOpen, setFreshStartOpen] = useState(false);
  const activeLlmQ = useQuery({
    queryKey: ["activeLlm"],
    queryFn: api.activeLlm,
    enabled: hasEffectiveAccess(user),
    staleTime: 60_000,
    retry: false,
  });
  const demoStatusQ = useQuery({
    queryKey: ["demoStatus"],
    queryFn: api.demoStatus,
    enabled: hasEffectiveAccess(user) && canAccess(user, adminRequirement("demodata")),
    staleTime: 60_000,
    retry: false,
  });
  const workspacesQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    enabled: hasEffectiveAccess(user),
    staleTime: 60_000,
    retry: false,
  });

  if (loading) {
    return (
      <div className="flex h-full items-center justify-center text-sm text-slate-500">
        Loading…
      </div>
    );
  }

  if (!user) {
    return <LoginPage />;
  }

  if (user.must_change_password) {
    return <ForcePasswordChange />;
  }

  if (!hasEffectiveAccess(user)) {
    return (
      <NoAccessScreen
        user={user}
        onLogout={() => void logout()}
        onRefresh={refresh}
      />
    );
  }

  const aiProvider = activeLlmQ.data?.provider ?? "";
  const aiModel = activeLlmQ.data?.model ?? "";
  const aiProviderLabel = PROVIDER_LABELS[aiProvider] ?? aiProvider;
  const isMac =
    typeof navigator !== "undefined" &&
    /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || "");
  const searchShortcutLabel = isMac ? "⌘K" : "Ctrl K";
  const demoWorkspaceActive = workspacesQ.isSuccess
    ? (workspacesQ.data?.workspaces ?? []).some((w) => w.is_demo)
    : (demoStatusQ.data?.loaded ?? false);

  return (
    <div className="flex h-full flex-col">
      <header className="flex min-w-0 items-center justify-between gap-2 border-b bg-brand-dark px-3 py-2.5 text-white sm:px-4 sm:py-3">
        <div className="flex min-w-0 items-center gap-2">
          <span className="shrink-0 text-lg" aria-hidden>🛡️</span>
          <Link to="/dashboard" className="truncate text-sm font-semibold sm:text-base">
            Sentinel Agentic Workbench
          </Link>
          {demoWorkspaceActive &&
            (canAccess(user, adminRequirement("demodata")) ? (
              <Link
                to="/admin/demodata"
                title="Synthetic Operation CloudPivot dataset active — click to manage Demo Data"
                className="hidden shrink-0 items-center gap-1 rounded-full border border-emerald-400/30 bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-medium text-emerald-200 transition hover:bg-emerald-500/25 md:inline-flex"
              >
                <span aria-hidden>🎬</span>
                <span>Demo Active</span>
              </Link>
            ) : (
              <span
                title="Synthetic Operation CloudPivot dataset active"
                className="hidden shrink-0 items-center gap-1 rounded-full border border-emerald-400/30 bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-medium text-emerald-200 md:inline-flex"
              >
                <span aria-hidden>🎬</span>
                <span>Demo Active</span>
              </span>
            ))}
        </div>
        <div className="flex min-w-0 shrink-0 items-center gap-2 text-sm sm:gap-2.5">
          <div className="hidden md:block">
            <TokenStatusPill />
          </div>
          <button
            onClick={() => {
              window.dispatchEvent(new KeyboardEvent("keydown", { key: "k", ctrlKey: true }));
            }}
            title={`Command Palette (${isMac ? "⌘K" : "Ctrl+K"})`}
            aria-label={`Search and Command Palette (${isMac ? "Command+K" : "Control+K"})`}
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/20 bg-white/10 px-2 py-1 text-xs text-white/85 hover:bg-white/20 sm:px-2.5"
          >
            <span>⌕</span>
            <span className="hidden sm:inline">Search</span>
            <kbd className="hidden rounded-sm bg-white/20 px-1 font-mono text-[10px] md:inline">
              {searchShortcutLabel}
            </kbd>
          </button>
          <HelpMenu />
          {has("settings.write") && (
            <button
              type="button"
              onClick={() => setFreshStartOpen(true)}
              title="Fresh Start / Selective Data Reset (preserves tokens, workspaces & LLM connections)"
              aria-label="Fresh Start and Selective Data Reset"
              className="inline-flex items-center gap-1 rounded-lg border border-rose-300/35 bg-rose-500/15 px-2 py-1 text-xs font-medium text-rose-100 transition hover:bg-rose-500/30 sm:px-2.5"
            >
              <span aria-hidden>🧹</span>
              <span className="hidden md:inline">Fresh Start</span>
            </button>
          )}
          <div className="hidden lg:block">
            <ContextDocumentationHelp pathname={location.pathname} />
          </div>
          {aiProvider ? (
            has("settings.read") ? (
              <Link
                to="/admin/providers"
                title="Change AI provider"
                className="hidden items-center gap-1.5 rounded-lg border border-white/20 bg-white/10 px-2.5 py-1 text-xs text-white/80 hover:bg-white/20 xl:flex"
              >
                <span>🧠</span>
                <span className="font-medium text-white/90">{aiProviderLabel}</span>
                {aiModel && <span className="max-w-36 truncate text-white/80">· {aiModel}</span>}
                <span className="text-white/80">⚙︎</span>
              </Link>
            ) : (
              <span
                title="Active AI model"
                className="hidden items-center gap-1.5 rounded-lg border border-white/20 bg-white/10 px-2.5 py-1 text-xs text-white/80 xl:flex"
              >
                <span>🧠</span>
                <span className="font-medium text-white/90">{aiProviderLabel}</span>
                {aiModel && <span className="max-w-36 truncate text-white/80">· {aiModel}</span>}
              </span>
            )
          ) : null}
          <span
            className="hidden rounded-sm bg-white/10 px-1.5 py-0.5 text-xs font-medium text-white/70 xl:inline-block"
            title={`Sentinel Agentic Workbench ${APP_VERSION}`}
          >
            {APP_VERSION_DISPLAY}
          </span>
          <UserMenu user={user} onLogout={() => void logout()} onRefresh={refresh} />
        </div>
      </header>

      <CommandPalette />
      <RecentItemTracker />
      <WelcomeModal />
      {freshStartOpen && (
        <Suspense fallback={null}>
          <FreshStartModal open={freshStartOpen} onClose={() => setFreshStartOpen(false)} />
        </Suspense>
      )}

      <div className="min-h-0 flex-1">
        <Routes>
          <Route path="/" element={<Navigate to="/dashboard" replace />} />
          <Route path="/dashboard" element={<ChatView />} />
          <Route path="/chat" element={<ChatView />} />
          <Route path="/c/:chatId" element={<ChatView />} />

          {/* Operations */}
          <Route path="/warroom" element={<ChatView />} />
          <Route path="/warroom/:id" element={<ChatView />} />
          <Route path="/live-watch" element={<ChatView />} />
          <Route path="/cohort-audit" element={<ChatView />} />
          <Route path="/incidents" element={<ChatView />} />
          <Route path="/graph" element={<ChatView />} />
          <Route path="/graph/:focusId" element={<ChatView />} />
          <Route path="/cases" element={<ChatView />} />
          <Route path="/cases/:id" element={<ChatView />} />
          <Route path="/folder-workspaces" element={<ChatView />} />
          <Route path="/evidence" element={<ChatView />} />
          <Route path="/approvals" element={<ChatView />} />

          {/* Proactive SOC */}
          <Route path="/proactive" element={<ChatView />} />
          <Route path="/insights" element={<ChatView />} />
          <Route path="/insights/:section" element={<ChatView />} />
          <Route path="/coverage" element={<ChatView />} />
          <Route path="/rule-studio" element={<ChatView />} />
          <Route path="/portal-workbooks" element={<ChatView />} />
          <Route path="/finops" element={<ChatView />} />
          <Route path="/finops/:tab" element={<ChatView />} />
          <Route path="/connector-health" element={<ChatView />} />
          <Route path="/rule-tuning" element={<ChatView />} />
          <Route path="/ueba" element={<ChatView />} />
          <Route path="/sentinel-ops" element={<ChatView />} />
          <Route path="/identity" element={<Navigate to="/entra/findings" replace />} />
          <Route path="/identity/pim" element={<Navigate to="/entra/privileged?sub=jit-hygiene" replace />} />
          <Route path="/identity/app-registrations" element={<Navigate to="/entra/applications?sub=registrations" replace />} />
          <Route path="/identity/*" element={<Navigate to="/entra" replace />} />
          <Route path="/entra" element={<ChatView />} />
          <Route path="/entra/:tab" element={<ChatView />} />
          <Route path="/entra/:tab/:sub" element={<ChatView />} />

          {/* Automations & Notifications */}
          <Route path="/automations" element={<ChatView />} />
          <Route path="/automations/:section" element={<ChatView />} />
          <Route path="/notifications" element={<ChatView />} />

          {/* Settings / Administration */}
          <Route path="/admin" element={<ChatView />} />
          <Route path="/admin/workspaces" element={<Navigate to="/admin/tenants" replace />} />
          <Route path="/admin/sentineltools" element={<Navigate to="/admin/tools" replace />} />
          <Route path="/admin/:section" element={<ChatView />} />

          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Routes>
      </div>
    </div>
  );
}
