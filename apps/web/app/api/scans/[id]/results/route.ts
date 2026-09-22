import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

export async function GET(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params;

    const scan = await prisma.scan.findUnique({
      where: { id },
      include: {
        target: true,
        checkResults: {
          orderBy: { createdAt: "asc" },
        },
        findings: {
          orderBy: [
            { severity: "desc" },
            { createdAt: "asc" },
          ],
        },
      },
    });

    if (!scan) {
      return NextResponse.json({ error: "Scan not found." }, { status: 404 });
    }

    const passed = scan.checkResults.filter((c) => c.status === "PASS").length;
    const failed = scan.checkResults.filter((c) => c.status === "FAIL").length;
    const warnings = scan.checkResults.filter((c) => c.status === "WARNING").length;
    const errors = scan.checkResults.filter((c) => c.status === "ERROR").length;

    const severitySummary = {
      CRITICAL: scan.findings.filter((f) => f.severity === "CRITICAL").length,
      HIGH: scan.findings.filter((f) => f.severity === "HIGH").length,
      MEDIUM: scan.findings.filter((f) => f.severity === "MEDIUM").length,
      LOW: scan.findings.filter((f) => f.severity === "LOW").length,
      INFORMATIONAL: scan.findings.filter((f) => f.severity === "INFORMATIONAL").length,
    };

    const categorySummary: Record<string, number> = {};
    for (const f of scan.findings) {
      categorySummary[f.category] = (categorySummary[f.category] || 0) + 1;
    }

    return NextResponse.json({
      scan,
      metrics: {
        totalChecks: scan.checkResults.length,
        passed,
        failed,
        warnings,
        errors,
        severitySummary,
        categorySummary,
      },
    });
  } catch (error: any) {
    console.error("Error retrieving scan results:", error);
    return NextResponse.json(
      { error: "Failed to retrieve scan results." },
      { status: 500 }
    );
  }
}
