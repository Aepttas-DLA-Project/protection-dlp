import { useEffect, useState } from "react";
import { fetchJSON } from "../services/api.js";
import { asArray } from "../utils/dashboard.js";

const initialData = {
  summary: null,
  incidents: [],
  scores: [],
  departments: [],
  highRiskUsers: [],
  alerts: [],
  factorMetadata: null,
};

export default function useRiskAnalyticsData(enabled, refreshKey) {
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
        ["/risk/summary", "summary"],
        ["/risk/incidents", "incidents"],
        ["/risk/scores", "scores"],
        ["/risk/departments", "departments"],
        ["/risk/high-risk-users", "highRiskUsers"],
        ["/risk/alerts", "alerts"],
        ["/risk/factors", "factorMetadata"],
      ];
      const nextErrors = [];
      const results = await Promise.all(paths.map(async ([path, key]) => {
        try {
          return [key, await fetchJSON(path)];
        } catch (error) {
          console.warn(`${path} unavailable:`, error.message);
          nextErrors.push(`${path} could not be loaded: ${error.message}`);
          return [key, null];
        }
      }));

      const response = { ...initialData };
      results.forEach(([key, value]) => {
        response[key] = ["summary", "factorMetadata"].includes(key)
          ? value
          : asArray(value);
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
