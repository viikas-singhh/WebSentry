import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { fetchScannerStatus, fetchScannerResults } from "@/lib/scanner-client";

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
        checkResults: true,
        findings: true,
      },
    });

    if (!scan) {
      return NextResponse.json({ error: "Scan not found." }, { status: 404 });
    }

    // If scan is still in progress, query Python scanner service for live progress
    if (scan.status === "QUEUED" || scan.status === "RUNNING") {
      const scannerStatus = await fetchScannerStatus(id);

      if (scannerStatus) {
        // If scanner completed while polling, sync results to DB
        if (
          scannerStatus.status === "COMPLETED" ||
          scannerStatus.status === "COMPLETED_WITH_ERRORS" ||
          scannerStatus.status === "FAILED"
        ) {
          const results = await fetchScannerResults(id);
          if (results) {
            // Update scan status and completedAt
            await prisma.scan.update({
              where: { id },
              data: {
                status: results.status,
                startedAt: results.started_at ? new Date(results.started_at) : null,
                completedAt: results.completed_at ? new Date(results.completed_at) : new Date(),
                errorMessage: results.error_message,
              },
            });

            // Upsert check results
            for (const cr of results.check_results) {
              const existing = await prisma.checkResult.findFirst({
                where: { scanId: id, checkId: cr.check_id },
              });
              if (!existing) {
                await prisma.checkResult.create({
                  data: {
                    scanId: id,
                    checkId: cr.check_id,
                    checkName: cr.name,
                    category: cr.category,
                    status: cr.status,
                    severity: cr.severity,
                    confidence: cr.confidence,
                    affectedUrl: cr.affected_url,
                    summary: cr.summary,
                    evidence: cr.evidence,
                    remediation: cr.remediation,
                    references: JSON.stringify(cr.references),
                    executionTimeMs: cr.execution_time_ms,
                    errorMessage: cr.error_message,
                  },
                });
              }
            }

            // Upsert findings
            for (const f of results.findings) {
              const existing = await prisma.finding.findFirst({
                where: { scanId: id, checkId: f.check_id, title: f.title },
              });
              if (!existing) {
                await prisma.finding.create({
                  data: {
                    scanId: id,
                    checkId: f.check_id,
                    title: f.title,
                    category: f.category,
                    severity: f.severity,
                    confidence: f.confidence,
                    status: f.status || "OPEN",
                    affectedUrl: f.affected_url,
                    description: f.description,
                    impact: f.impact,
                    evidence: f.evidence,
                    remediation: f.remediation,
                    references: JSON.stringify(f.references),
                  },
                });
              }
            }
          }
        }

        // Return live state with scanner's current progress
        return NextResponse.json({
          scan: {
            ...scan,
            status: scannerStatus.status,
            currentCheck: scannerStatus.current_check,
            completedChecks: scannerStatus.completed_checks,
            totalChecks: scannerStatus.total_checks,
            scannerChecks: scannerStatus.checks,
          },
        });
      }
    }

    return NextResponse.json({
      scan: {
        ...scan,
        completedChecks: scan.checkResults.length,
        totalChecks: Math.max(scan.checkResults.length, 20),
      },
    });
  } catch (error: any) {
    console.error("Error retrieving scan status:", error);
    return NextResponse.json(
      { error: error.message || "Failed to retrieve scan." },
      { status: 500 }
    );
  }
}
