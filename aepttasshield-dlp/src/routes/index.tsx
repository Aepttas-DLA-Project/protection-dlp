import { createFileRoute } from "@tanstack/react-router";
import { DlpApp } from "../components/dlp/shell";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Security Dashboard | AepttasShield Enterprise DLP" },
      { name: "description", content: "Review the AepttasShield sample data-security, operations, risk and governance dashboard." },
      { property: "og:title", content: "Security Dashboard | AepttasShield" },
      { property: "og:description", content: "A consolidated sample view of enterprise data security, operations, risk and governance." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: Index,
});

function Index() {
  return <DlpApp />;
}
