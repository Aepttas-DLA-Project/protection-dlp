import { useEffect, useState } from "react";
import { fetchJSON } from "../services/api.js";
import { asArray } from "../utils/dashboard.js";

const initialData = {
  summary: null,
  anomalies: [],
  alerts: [],
  profiles: [],
};

export default function useUebaData(enabled, refreshKey) {
  const [data, setData] = useState(initialData);
  const [loading, setLoading] = useState(false);
  const [errors, setErrors] = useState([]);

  useEffect(() => {
    if (!enabled) return undefined;
    let active = true;

    async function load() {
      setLoading(true);
      setErrors([]);
      const paths = [
        ["/ueba/summary", "summary"],
        ["/ueba/anomalies", "anomalies"],
        ["/ueba/alerts", "alerts"],
        ["/ueba/profiles", "profiles"],
      ];
      const nextErrors = [];
      const results = await Promise.all(paths.map(async ([path, key]) => {
        try {
          return [key, await fetchJSON(path)];
        } catch (error) {
          console.warn(`UEBA ${path} unavailable:`, error.message);
          nextErrors.push(`UEBA ${path} could not be loaded: ${error.message}`);
          return [key, null];
        }
      }));

      const response = { ...initialData };
      results.forEach(([key, value]) => {
        response[key] = key === "summary" ? value : asArray(value);
      });

      if (active) {
        setData(response);
        setErrors(nextErrors);
        setLoading(false);
      }
    }

    load();
    return () => {
      active = false;
    };
  }, [enabled, refreshKey]);

  return { ...data, loading, errors };
}
