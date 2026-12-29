import { useEffect, useState } from "react";
import { fetchJSON, getApiBaseUrl } from "../services/api.js";
import { asArray } from "../utils/dashboard.js";

const initialData = {
  summary: null,
  incidents: [],
  scores: [],
  alerts: [],
};

async function loadOptionalList(path) {
  try {
    return { records: asArray(await fetchJSON(path)), error: null };
  } catch (error) {
    console.warn(`${path} unavailable:`, error.message);
    return { records: [], error: `${path} could not be loaded: ${error.message}` };
  }
}

export default function useDashboardData(refreshKey) {
  const [data, setData] = useState(initialData);
  const [loading, setLoading] = useState(true);
  const [errors, setErrors] = useState([]);

  useEffect(() => {
    let active = true;

    async function load() {
      setLoading(true);
      setErrors([]);
      const nextErrors = [];
      let summary = null;
      try {
        summary = await fetchJSON("/risk/summary");
      } catch (error) {
        console.error("Error loading risk summary:", error);
        nextErrors.push(
          `Risk summary could not be loaded. Make sure FastAPI is running at ${getApiBaseUrl()}.`,
        );
      }

      const [incidentResult, scoreResult, alertResult] = await Promise.all([
        loadOptionalList("/risk/incidents"),
        loadOptionalList("/risk/scores"),
        loadOptionalList("/risk/alerts"),
      ]);
      nextErrors.push(
        incidentResult.error,
        scoreResult.error,
        alertResult.error,
      );

      if (active) {
        setData({
          summary,
          incidents: incidentResult.records,
          scores: scoreResult.records,
          alerts: alertResult.records,
        });
        setErrors(nextErrors.filter(Boolean));
        setLoading(false);
      }
    }

    load();
    return () => {
      active = false;
    };
  }, [refreshKey]);

  return { ...data, loading, errors };
}
