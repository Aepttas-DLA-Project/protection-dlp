import { useEffect, useRef } from "react";
import Chart from "chart.js/auto";

const axisOptions = {
  responsive: true,
  maintainAspectRatio: false,
};

function useChart(canvasRef, createConfig, updateChart, dependencies) {
  const chartRef = useRef(null);

  useEffect(() => {
    if (!canvasRef.current) return undefined;
    chartRef.current = new Chart(canvasRef.current, createConfig());
    return () => {
      chartRef.current?.destroy();
      chartRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (chartRef.current) updateChart(chartRef.current);
  }, dependencies);
}

export function ActivityChart({ values }) {
  const canvasRef = useRef(null);
  const createConfig = () => ({
    type: "line",
    data: {
      labels: ["00:00", "04:00", "08:00", "12:00", "16:00", "20:00", "24:00"],
      datasets: [{
        data: values,
        borderColor: "#7c5cff",
        backgroundColor: "rgba(124,92,255,.15)",
        fill: true,
        tension: 0.4,
        borderWidth: 3,
        pointRadius: 0,
      }],
    },
    options: {
      ...axisOptions,
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { display: false }, ticks: { color: "#62708c", font: { size: 9 } } },
        y: {
          beginAtZero: true,
          grid: { color: "rgba(80,100,140,.08)" },
          ticks: { color: "#62708c", font: { size: 9 } },
        },
      },
    },
  });

  useChart(canvasRef, createConfig, (chart) => {
    chart.data.datasets[0].data = values;
    chart.update();
  }, [values]);
  return <canvas ref={canvasRef} aria-label="DLP activity chart" role="img" />;
}

export function DoughnutChart({ labels, values, colors, cutout = "68%" }) {
  const canvasRef = useRef(null);
  const createConfig = () => ({
    type: "doughnut",
    data: {
      labels,
      datasets: [{
        data: values,
        backgroundColor: colors,
        borderWidth: 0,
      }],
    },
    options: {
      ...axisOptions,
      cutout,
      plugins: {
        legend: {
          position: "bottom",
          labels: { color: "#8997b2", font: { size: 9 }, padding: 15 },
        },
      },
    },
  });

  useChart(canvasRef, createConfig, (chart) => {
    chart.data.labels = labels;
    chart.data.datasets[0].data = values;
    chart.data.datasets[0].backgroundColor = colors;
    chart.update();
  }, [labels, values, colors]);
  return <canvas ref={canvasRef} role="img" aria-label="Risk distribution chart" />;
}
