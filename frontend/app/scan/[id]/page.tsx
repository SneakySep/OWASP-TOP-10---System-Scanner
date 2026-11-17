import type { Metadata } from "next";
import ScanView from "@/components/ScanView";

export const metadata: Metadata = {
  title: "Scan report — SAST Scanner",
};

export default async function ScanReportPage({
  params,
}: {
  // Next 15 made route params a Promise; awaiting them is required.
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  return <ScanView scanId={id} />;
}
