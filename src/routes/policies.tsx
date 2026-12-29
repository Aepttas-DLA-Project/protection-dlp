
import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useState } from "react";

export const Route = createFileRoute("/policies")({
  component: PoliciesPage,
});

type Policy = {
  id: number;
  name: string;
  description: string;
  enabled: boolean;
};

function PoliciesPage() {
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [loading, setLoading] = useState(true);

  // Fetch policies from database
  useEffect(() => {
    fetch("http://localhost:5000/api/policies")
      .then((response) => {
        if (!response.ok) {
          throw new Error("Failed to fetch policies");
        }
        return response.json();
      })
      .then((data) => {
        const formattedPolicies: Policy[] = data.map((item: any) => ({
          id: item.id,
          name: item.name,
          description: item.description,
          enabled: item.enabled === 1 || item.enabled === true,
        }));

        setPolicies(formattedPolicies);
      })
      .catch((error) => {
        console.error("Policies API Error:", error);
        alert("Unable to load policies. Check backend.");
      })
      .finally(() => {
        setLoading(false);
      });
  }, []);

  const enabledCount = policies.filter(
    (policy) => policy.enabled
  ).length;

  const disabledCount = policies.length - enabledCount;

  const policyPieGradient = `conic-gradient(
    #10b981 0% ${(enabledCount / Math.max(policies.length, 1)) * 100}%,
    #f59e0b ${(enabledCount / Math.max(policies.length, 1)) * 100}% 100%
  )`;

  // Update policy status in database
  const togglePolicy = async (id: number) => {
    const policy = policies.find((item) => item.id === id);

    if (!policy) return;

    const newEnabledStatus = !policy.enabled;

    try {
      const response = await fetch(
        `http://localhost:5000/api/policies/${id}`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            enabled: newEnabledStatus,
          }),
        }
      );

      if (!response.ok) {
        throw new Error("Failed to update policy");
      }

      setPolicies((currentPolicies) =>
        currentPolicies.map((item) =>
          item.id === id
            ? { ...item, enabled: newEnabledStatus }
            : item
        )
      );
    } catch (error) {
      console.error("Update Policy API Error:", error);
      alert("Unable to update policy. Check backend.");
    }
  };

  return (
    <div className="min-h-screen bg-[#0b0f19] p-6 text-slate-100 md:p-8">
      {/* Header */}
      <div className="mb-8">
        <div className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.2em] text-slate-400">
          <span>Security Operations</span>
          <span className="text-indigo-400">/</span>
          <span>Policies</span>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-3xl font-bold tracking-tight">
              Policy Management
            </h1>
            <p className="mt-2 text-sm text-slate-400">
              Manage, monitor, and control data protection policies.
            </p>
          </div>

          <div className="flex items-center gap-2 rounded-lg border border-emerald-500/20 bg-emerald-500/10 px-4 py-2">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            <span className="text-sm text-emerald-400">
              Policy System Active
            </span>
          </div>
        </div>
      </div>

      {/* Statistics */}
      <div className="mb-8 grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3">
        <div className="rounded-xl border border-slate-700/70 bg-[#111827] p-6">
          <div className="flex items-center justify-between">
            <p className="text-sm text-slate-400">Total Policies</p>
            <span className="rounded-lg bg-indigo-500/10 px-3 py-2 text-indigo-400">
              ◈
            </span>
          </div>
          <p className="mt-4 text-4xl font-bold">
            {String(policies.length).padStart(2, "0")}
          </p>
          <p className="mt-2 text-xs text-slate-500">
            All configured policies
          </p>
        </div>

        <div className="rounded-xl border border-slate-700/70 bg-[#111827] p-6">
          <div className="flex items-center justify-between">
            <p className="text-sm text-slate-400">Enabled Policies</p>
            <span className="rounded-lg bg-emerald-500/10 px-3 py-2 text-emerald-400">
              ✓
            </span>
          </div>
          <p className="mt-4 text-4xl font-bold text-emerald-400">
            {String(enabledCount).padStart(2, "0")}
          </p>
          <p className="mt-2 text-xs text-slate-500">
            Currently active
          </p>
        </div>

        <div className="rounded-xl border border-slate-700/70 bg-[#111827] p-6">
          <div className="flex items-center justify-between">
            <p className="text-sm text-slate-400">Disabled Policies</p>
            <span className="rounded-lg bg-amber-500/10 px-3 py-2 text-amber-400">
              !
            </span>
          </div>
          <p className="mt-4 text-4xl font-bold text-amber-400">
            {String(disabledCount).padStart(2, "0")}
          </p>
          <p className="mt-2 text-xs text-slate-500">
            Currently inactive
          </p>
        </div>
      </div>

      {/* Policy Status Pie Chart */}
      <div className="mb-8 rounded-xl border border-slate-700/70 bg-[#111827]">
        <div className="border-b border-slate-700/70 px-6 py-5">
          <h2 className="text-lg font-semibold">
            Policy Status Pie Chart
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            Distribution of enabled and disabled policies.
          </p>
        </div>

        <div className="flex flex-wrap items-center justify-center gap-10 p-6">
          <div
            className="relative flex size-48 items-center justify-center rounded-full"
            style={{ background: policyPieGradient }}
          >
            <div className="flex size-28 flex-col items-center justify-center rounded-full bg-[#111827]">
              <span className="text-3xl font-bold">
                {policies.length}
              </span>
              <span className="text-xs text-slate-400">
                Policies
              </span>
            </div>
          </div>

          <div className="space-y-5">
            <div className="flex items-center gap-3">
              <span className="size-3 rounded-full bg-emerald-500" />
              <span className="text-sm text-slate-400">
                Enabled Policies
              </span>
              <span className="font-bold">{enabledCount}</span>
            </div>

            <div className="flex items-center gap-3">
              <span className="size-3 rounded-full bg-amber-500" />
              <span className="text-sm text-slate-400">
                Disabled Policies
              </span>
              <span className="font-bold">{disabledCount}</span>
            </div>
          </div>
        </div>
      </div>

      {/* Policy List */}
      <div className="overflow-hidden rounded-xl border border-slate-700/70 bg-[#111827]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-700/70 px-6 py-5">
          <div>
            <h2 className="text-lg font-semibold">Policy List</h2>
            <p className="mt-1 text-sm text-slate-400">
              Review and manage your organization's policies.
            </p>
          </div>

          <span className="rounded-md border border-slate-700 bg-slate-800/60 px-3 py-1.5 text-xs text-slate-300">
            {policies.length} policies found
          </span>
        </div>

        {loading ? (
          <div className="p-8 text-center text-sm text-slate-400">
            Loading policies from database...
          </div>
        ) : (
          <div className="divide-y divide-slate-700/60">
            {policies.map((policy) => (
              <div
                key={policy.id}
                className="flex flex-wrap items-center justify-between gap-4 px-6 py-6 transition-colors hover:bg-slate-800/30"
              >
                <div className="flex min-w-0 items-start gap-4">
                  <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg border border-indigo-500/20 bg-indigo-500/10 text-xl text-indigo-400">
                    ◈
                  </div>

                  <div>
                    <h3 className="font-semibold text-slate-100">
                      {policy.name}
                    </h3>

                    <p className="mt-1 text-sm text-slate-400">
                      {policy.description}
                    </p>

                    <div className="mt-3">
                      <span
                        className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium ${
                          policy.enabled
                            ? "border-emerald-500/20 bg-emerald-500/10 text-emerald-400"
                            : "border-slate-600 bg-slate-800 text-slate-400"
                        }`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${
                            policy.enabled
                              ? "bg-emerald-400"
                              : "bg-slate-500"
                          }`}
                        />
                        {policy.enabled ? "Enabled" : "Disabled"}
                      </span>
                    </div>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => togglePolicy(policy.id)}
                  className={`rounded-lg border px-5 py-2.5 text-sm font-medium transition-all ${
                    policy.enabled
                      ? "border-rose-500/30 bg-rose-500/10 text-rose-400 hover:bg-rose-500/20"
                      : "border-emerald-500/30 bg-emerald-500/10 text-emerald-400 hover:bg-emerald-500/20"
                  }`}
                >
                  {policy.enabled ? "Disable Policy" : "Enable Policy"}
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Footer */}
      <div className="mt-5 flex items-center gap-2 text-xs text-slate-500">
        <span className="text-indigo-400">ⓘ</span>
        Policy status changes are saved to the database.
      </div>
    </div>
  );
}
