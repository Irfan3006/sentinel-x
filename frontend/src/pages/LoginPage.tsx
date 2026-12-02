import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Lock, Shield, UserPlus } from "lucide-react";
import { useAuth } from "../hooks/useAuth";

export default function LoginPage() {
  const { login, register } = useAuth();
  const navigate = useNavigate();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [username, setUsername] = useState("admin");
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      if (mode === "login") {
        await login(username, password);
      } else {
        await register(username, email, password, fullName);
      }
      navigate("/");
    } catch (err: unknown) {
      const detail = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      setError(detail || "Authentication failed. Please check credentials.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#060b14] flex items-center justify-center p-4">
      <div className="w-full max-w-md bg-[#0c1424] border border-[#1e2d4a] rounded-2xl p-6 shadow-2xl">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-11 h-11 rounded-xl bg-cyan-500/15 border border-cyan-400/40 flex items-center justify-center">
            <Shield className="w-6 h-6 text-cyan-400" />
          </div>
          <div>
            <h1 className="text-lg font-bold tracking-wide text-slate-100">SENTINEL-X</h1>
            <p className="text-xs text-slate-400">AI Multi-Agent Network Traffic Intelligence & Defense</p>
          </div>
        </div>

        <div className="flex rounded-lg bg-[#060b14] p-1 border border-[#1e2d4a] mb-5">
          <button
            type="button"
            onClick={() => setMode("login")}
            className={`flex-1 py-1.5 text-xs font-medium rounded-md transition-colors ${
              mode === "login" ? "bg-cyan-500/20 text-cyan-300" : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Sign In
          </button>
          <button
            type="button"
            onClick={() => setMode("register")}
            className={`flex-1 py-1.5 text-xs font-medium rounded-md transition-colors ${
              mode === "register" ? "bg-cyan-500/20 text-cyan-300" : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Register Analyst
          </button>
        </div>

        {error && (
          <div className="mb-4 px-3 py-2 rounded-lg bg-rose-500/15 border border-rose-500/30 text-xs text-rose-300">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Username</label>
            <input
              type="text"
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-sm text-slate-100 focus:outline-none focus:border-cyan-400"
              placeholder="admin"
            />
          </div>

          {mode === "register" && (
            <>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Email</label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-sm text-slate-100 focus:outline-none focus:border-cyan-400"
                  placeholder="analyst@university.edu"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Full Name</label>
                <input
                  type="text"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-sm text-slate-100 focus:outline-none focus:border-cyan-400"
                  placeholder="SOC Analyst"
                />
              </div>
            </>
          )}

          <div>
            <label className="block text-xs text-slate-400 mb-1">Password</label>
            <input
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-[#060b14] border border-[#1e2d4a] text-sm text-slate-100 focus:outline-none focus:border-cyan-400"
              placeholder="••••••••"
            />
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full py-2.5 px-4 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm flex items-center justify-center gap-2 transition-colors disabled:opacity-50"
          >
            {mode === "login" ? <Lock className="w-4 h-4" /> : <UserPlus className="w-4 h-4" />}
            {submitting ? "Authenticating..." : mode === "login" ? "Authenticate to SOC" : "Create Analyst Account"}
          </button>
        </form>

        <div className="mt-5 pt-4 border-t border-[#1e2d4a] text-[11px] text-slate-400">
          Default seed admin username: <code className="text-cyan-300">admin</code> (configured in <code className="text-slate-300">.env</code>).
        </div>
      </div>
    </div>
  );
}
