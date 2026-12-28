import { useEffect, useState } from "react";
import type { ApiResponse } from "./mock-api";

/** Generic loader for the DLP API layer: loading, error, latency and reload state. */
export function useApi<T>(call: () => Promise<ApiResponse<T>>, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [latency, setLatency] = useState<number | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    setLatency(null);
    call()
      .then((response) => {
        if (cancelled) return;
        setLatency(response.latencyMs);
        if (!response.ok) {
          setError(response.error ?? `Request failed with status ${response.status}`);
          setData(null);
        } else {
          setData(response.data);
        }
        setLoading(false);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        const message = err instanceof Error ? err.message : "Network error while contacting backend";
        setError(message);
        setLoading(false);
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reloadKey, ...deps]);

  return { data, loading, error, latency, reload: () => setReloadKey((key) => key + 1) };
}
