import { useState } from "react";
import { Check, Eye, EyeOff, Fingerprint, KeyRound, Loader2, LockKeyhole, Mail, ShieldCheck, TriangleAlert, User } from "lucide-react";
import { Button } from "./shared";
import { dlpApi, type SessionUser } from "./mock-api";

export function AuthScreen({
  onAuthenticated,
  onCancel,
}: {
  onAuthenticated: (user: SessionUser) => void;
  onCancel?: () => void;
}) {
  const [mode, setMode] = useState<"signin" | "register">("signin");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [show, setShow] = useState(false);
  const [remember, setRemember] = useState(true);
  const [mfa, setMfa] = useState("");
  const [mfaToken, setMfaToken] = useState("");
  const [totpSetup, setTotpSetup] = useState<{ secret: string; uri: string } | null>(null);
  const [stage, setStage] = useState<"credentials" | "mfa">("credentials");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submitCredentials(event: React.FormEvent) {
    event.preventDefault();
    setError("");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return setError("Enter a valid work email address.");
    if (password.length < 6) return setError("Password must be at least 6 characters.");
    setBusy(true);
    const response = await dlpApi.login(email, password);
    setBusy(false);
    if (!response.ok || !response.data) {
      return setError(response.error ?? "Invalid credentials. Authentication service returned 401.");
    }
    if (response.data.mfaToken) {
      setMfaToken(response.data.mfaToken);
      setStage("mfa");
      return;
    }
    onAuthenticated(response.data.user);
  }

  async function submitRegister(event: React.FormEvent) {
    event.preventDefault();
    setError("");
    if (name.trim().length < 2) return setError("Enter your full name (at least 2 characters).");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return setError("Enter a valid work email address.");
    if (password.length < 8) return setError("Password must be at least 8 characters.");
    setBusy(true);
    const response = await dlpApi.register(name.trim(), email.trim(), password);
    setBusy(false);
    if (!response.ok || !response.data) {
      return setError(response.error ?? "Unable to register account.");
    }
    setTotpSetup({ secret: response.data.totpSecret, uri: response.data.otpauthUri });
  }

  async function submitMfa(event: React.FormEvent) {
    event.preventDefault();
    setError("");
    if (!/^\d{6}$/.test(mfa)) return setError("Enter the 6-digit code from your authenticator app.");
    setBusy(true);
    const response = await dlpApi.verifyMfa(mfaToken, mfa);
    setBusy(false);
    if (!response.ok || !response.data) {
      return setError(response.error ?? "Invalid authenticator code. Please try again.");
    }
    onAuthenticated(response.data.user);
  }

  return (
    <div className="grid min-h-screen bg-background text-foreground lg:grid-cols-2">
      <div className="relative hidden flex-col justify-between overflow-hidden border-r border-border bg-sidebar p-10 lg:flex">
        <div className="flex items-center gap-3">
          <div className="flex size-10 items-center justify-center rounded-md bg-primary text-primary-foreground"><ShieldCheck size={22} /></div>
          <div>
            <p className="text-base font-black tracking-wide">AEPTTAS<span className="text-primary">SHIELD</span></p>
            <p className="text-[9px] uppercase tracking-[0.18em] text-muted-foreground">Enterprise DLP Platform</p>
          </div>
        </div>
        <div>
          <h2 className="max-w-md text-3xl font-bold leading-tight">Protect sensitive data across every endpoint, channel and cloud.</h2>
          <p className="mt-4 max-w-md text-sm leading-6 text-muted-foreground">Classification, data discovery, lineage provenance, incident response, compliance evidence and real-time monitoring in one console.</p>
          <div className="mt-8 grid grid-cols-3 gap-4">
            {[["1,248", "Endpoints"], ["99.2K", "Records classified"], ["24/7", "Monitoring"]].map(([value, label]) => (
              <div key={label} className="rounded-lg border border-border bg-card p-4">
                <p className="text-xl font-bold">{value}</p>
                <p className="mt-1 text-[10px] text-muted-foreground">{label}</p>
              </div>
            ))}
          </div>
        </div>
        <p className="text-[10px] text-muted-foreground">AepttasShield Enterprise DLP · TOTP multi-factor security</p>
      </div>

      <div className="flex items-center justify-center p-5 sm:p-10">
        <div className="w-full max-w-sm">
          <div className="mb-8 flex items-center gap-3 lg:hidden">
            <div className="flex size-9 items-center justify-center rounded-md bg-primary text-primary-foreground"><ShieldCheck size={20} /></div>
            <p className="text-sm font-black tracking-wide">AEPTTAS<span className="text-primary">SHIELD</span></p>
          </div>

          {totpSetup ? (
            <div className="space-y-4">
              <div className="flex size-11 items-center justify-center rounded-full bg-success-soft text-success"><Check size={22} /></div>
              <h1 className="text-2xl font-bold">Account created</h1>
              <p className="text-sm text-muted-foreground">Add this TOTP secret key to your authenticator app before signing in:</p>
              <div className="rounded-md border border-border bg-secondary/50 p-3">
                <p className="text-[10px] font-bold uppercase tracking-wider text-muted-foreground">Authenticator Secret (Base32)</p>
                <p className="mt-1 break-all font-mono text-xs font-semibold text-foreground">{totpSetup.secret}</p>
              </div>
              <Button
                type="button"
                variant="primary"
                className="w-full"
                onClick={() => {
                  setTotpSetup(null);
                  setMode("signin");
                  setPassword("");
                }}
              >
                Continue to Sign in
              </Button>
            </div>
          ) : stage === "credentials" && mode === "register" ? (
            <form onSubmit={submitRegister} noValidate>
              <h1 className="text-2xl font-bold">Create account</h1>
              <p className="mt-2 text-sm text-muted-foreground">Register a new administrator profile with TOTP verification.</p>

              <label className="mt-6 block text-sm font-semibold" htmlFor="reg-name">Full name</label>
              <div className="relative mt-2">
                <User size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
                <input id="reg-name" type="text" value={name} onChange={(event) => setName(event.target.value)} className="h-11 w-full rounded-md border border-input bg-field pl-10 pr-3 text-sm outline-none focus:border-primary focus:ring-2 focus:ring-primary/20" placeholder="Your name" />
              </div>

              <label className="mt-4 block text-sm font-semibold" htmlFor="reg-email">Work email</label>
              <div className="relative mt-2">
                <Mail size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
                <input id="reg-email" type="email" value={email} onChange={(event) => setEmail(event.target.value)} className="h-11 w-full rounded-md border border-input bg-field pl-10 pr-3 text-sm outline-none focus:border-primary focus:ring-2 focus:ring-primary/20" placeholder="you@company.com" />
              </div>

              <label className="mt-4 block text-sm font-semibold" htmlFor="reg-password">Password (min 8 chars)</label>
              <div className="relative mt-2">
                <LockKeyhole size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
                <input id="reg-password" type={show ? "text" : "password"} value={password} onChange={(event) => setPassword(event.target.value)} className="h-11 w-full rounded-md border border-input bg-field pl-10 pr-10 text-sm outline-none focus:border-primary focus:ring-2 focus:ring-primary/20" placeholder="••••••••" />
                <button type="button" aria-label={show ? "Hide password" : "Show password"} onClick={() => setShow(!show)} className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground">{show ? <EyeOff size={16} /> : <Eye size={16} />}</button>
              </div>

              {error && <p className="mt-4 flex items-center gap-2 rounded-md border border-destructive/25 bg-danger-soft px-3 py-2 text-xs font-semibold text-danger"><TriangleAlert size={14} /> {error}</p>}

              <Button type="submit" variant="primary" className="mt-6 w-full" disabled={busy}>{busy ? <><Loader2 size={16} className="animate-spin" /> Creating account</> : "Register account"}</Button>
              <Button type="button" variant="ghost" className="mt-3 w-full" onClick={() => { setError(""); setMode("signin"); }}>Already have an account? Sign in</Button>
              {onCancel && <Button type="button" variant="secondary" className="mt-2 w-full" onClick={onCancel}>Return to DLP console</Button>}
            </form>
          ) : stage === "credentials" ? (
            <form onSubmit={submitCredentials} noValidate>
              <h1 className="text-2xl font-bold">Sign in</h1>
              <p className="mt-2 text-sm text-muted-foreground">Use your corporate account to access the DLP console.</p>

              <label className="mt-7 block text-sm font-semibold" htmlFor="email">Work email</label>
              <div className="relative mt-2">
                <Mail size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
                <input id="email" type="email" value={email} onChange={(event) => setEmail(event.target.value)} className="h-11 w-full rounded-md border border-input bg-field pl-10 pr-3 text-sm outline-none focus:border-primary focus:ring-2 focus:ring-primary/20" placeholder="you@company.com" />
              </div>

              <label className="mt-4 block text-sm font-semibold" htmlFor="password">Password</label>
              <div className="relative mt-2">
                <LockKeyhole size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
                <input id="password" type={show ? "text" : "password"} value={password} onChange={(event) => setPassword(event.target.value)} className="h-11 w-full rounded-md border border-input bg-field pl-10 pr-10 text-sm outline-none focus:border-primary focus:ring-2 focus:ring-primary/20" placeholder="••••••••" />
                <button type="button" aria-label={show ? "Hide password" : "Show password"} onClick={() => setShow(!show)} className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground">{show ? <EyeOff size={16} /> : <Eye size={16} />}</button>
              </div>

              <div className="mt-4 flex items-center justify-between text-xs">
                <label className="flex items-center gap-2 text-muted-foreground"><input type="checkbox" checked={remember} onChange={(event) => setRemember(event.target.checked)} className="accent-primary" /> Keep me signed in</label>
                <button type="button" className="font-semibold text-primary hover:underline" onClick={() => { setError(""); setMode("register"); }}>Create account</button>
              </div>

              {error && <p className="mt-4 flex items-center gap-2 rounded-md border border-destructive/25 bg-danger-soft px-3 py-2 text-xs font-semibold text-danger"><TriangleAlert size={14} /> {error}</p>}

              <Button type="submit" variant="primary" className="mt-6 w-full" disabled={busy}>{busy ? <><Loader2 size={16} className="animate-spin" /> Authenticating</> : "Continue"}</Button>
              <Button type="button" className="mt-3 w-full"><Fingerprint size={16} /> Single sign-on (SAML)</Button>
              {onCancel && <Button type="button" variant="ghost" className="mt-3 w-full" onClick={onCancel}><KeyRound size={15} /> Return to DLP console</Button>}
            </form>
          ) : (
            <form onSubmit={submitMfa} noValidate>
              <h1 className="text-2xl font-bold">Two-factor verification</h1>
              <p className="mt-2 text-sm text-muted-foreground">Enter the current 6-digit TOTP code from your authenticator app.</p>
              <input inputMode="numeric" maxLength={6} value={mfa} onChange={(event) => setMfa(event.target.value.replace(/\D/g, ""))} className="mt-6 h-14 w-full rounded-md border border-input bg-field text-center font-mono text-2xl tracking-[0.5em] outline-none focus:border-primary" placeholder="000000" aria-label="Verification code" />
              {error && <p className="mt-4 flex items-center gap-2 rounded-md border border-destructive/25 bg-danger-soft px-3 py-2 text-xs font-semibold text-danger"><TriangleAlert size={14} /> {error}</p>}
              <Button type="submit" variant="primary" className="mt-6 w-full" disabled={busy}>{busy ? <><Loader2 size={16} className="animate-spin" /> Verifying</> : "Verify and sign in"}</Button>
              <Button type="button" variant="ghost" className="mt-3 w-full" onClick={() => setStage("credentials")}>Back to sign in</Button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
