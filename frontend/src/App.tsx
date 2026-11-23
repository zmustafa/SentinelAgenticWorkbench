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
  const demoWorkspaceActive =
    (demoStatusQ.data?.loaded ?? false) ||
    (workspacesQ.data?.workspaces ?? []).some((w) => w.is_demo);

  return (
    <div className="flex h-full flex-col">
      <header className="flex items-center justify-between border-b bg-brand-dark px-4 py-3 text-white">
        <div className="flex items-center gap-2.5">
          <span className="text-lg">🛡️</span>
          <Link to="/dashboard" className="font-semibold">
            Sentinel Agentic Workbench
          </Link>
          {demoWorkspaceActive &&
            (canAccess(user, adminRequirement("demodata")) ? (
              <Link
                to="/admin/demodata"
                title="Synthetic Operation CloudPivot dataset active — click to manage Demo Data"
                className="hidden items-center gap-1 rounded-full border border-emerald-400/30 bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-medium text-emerald-200 transition hover:bg-emerald-500/25 sm:inline-flex"
              >
                <span aria-hidden>🎬</span>
                <span>Demo Workspace Active</span>
              </Link>
            ) : (
              <span
                title="Synthetic Operation CloudPivot dataset active"
                className="hidden items-center gap-1 rounded-full border border-emerald-400/30 bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-medium text-emerald-200 sm:inline-flex"
              >
                <span aria-hidden>🎬</span>
                <span>Demo Workspace Active</span>
              </span>
            ))}
        </div>
        <div className="min-w-0 flex items-center gap-3 text-sm">
          <TokenStatusPill />
          <button
            onClick={() => {
              window.dispatchEvent(new KeyboardEvent("keydown", { key: "k", ctrlKey: true }));
            }}
            title="Search (Ctrl/⌘ + K)"
            className="hidden items-center gap-2 rounded-lg border border-white/20 bg-white/10 px-2.5 py-1 text-xs text-white/80 hover:bg-white/20 sm:flex"
          >
            <span>⌕ Search</span>
            <kbd className="rounded-sm bg-white/20 px-1 text-[10px]">⌘K</kbd>
          </button>
          <HelpMenu />
          <ContextDocumentationHelp pathname={location.pathname} />
          {aiProvider ? (
            has("settings.read") ? (
              <Link
                to="/admin/providers"
                title="Change AI provider"
                className="hidden items-center gap-1.5 rounded-lg border border-white/20 bg-white/10 px-2.5 py-1 text-xs text-white/80 hover:bg-white/20 md:flex"
              >
                <span>🧠</span>
                <span className="font-medium text-white/90">{aiProviderLabel}</span>
                {aiModel && <span className="text-white/80">· {aiModel}</span>}
                <span className="text-white/80">⚙︎</span>
              </Link>
            ) : (
              <span
                title="Active AI model"
                className="hidden items-center gap-1.5 rounded-lg border border-white/20 bg-white/10 px-2.5 py-1 text-xs text-white/80 md:flex"
              >
                <span>🧠</span>
                <span className="font-medium text-white/90">{aiProviderLabel}</span>
                {aiModel && <span className="text-white/80">· {aiModel}</span>}
              </span>
            )
          ) : null}
          <span
            className="rounded-sm bg-white/10 px-1.5 py-0.5 text-xs font-medium text-white/70"
            title={`Sentinel Agentic Workbench ${APP_VERSION}`}
          >
            {APP_VERSION_DISPLAY}
          </span>
          <Link to="/dashboard" className="hidden rounded-sm px-2 py-1 hover:bg-white/10 lg:inline-block">
            SOC Dashboard
          </Link>
          {canAccess(user, adminRequirement(undefined)) && (
            <Link to="/admin" className="hidden rounded-sm px-2 py-1 hover:bg-white/10 lg:inline-block">
              Settings
            </Link>
          )}
          <UserMenu user={user} onLogout={() => void logout()} onRefresh={refresh} />
        </div>
      </header>

      <CommandPalette />
      <RecentItemTracker />
      <WelcomeModal />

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
