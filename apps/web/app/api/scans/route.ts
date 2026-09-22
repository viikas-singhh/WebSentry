import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { validateAndNormalizeTargetUrl } from "@/lib/url-validator";
import { triggerScannerStart } from "@/lib/scanner-client";

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const { targetUrl, scanProfile = "basic", environment = "Production" } = body;

    // 1. Validation & Normalization
    const valResult = validateAndNormalizeTargetUrl(targetUrl);
    if (!valResult.isValid || !valResult.normalizedUrl) {
      return NextResponse.json(
        { error: valResult.error || "Invalid target URL." },
        { status: 400 }
      );
    }

    const { normalizedUrl, hostname, scheme } = valResult;

    // 2. Persist Target in database
    let target = await prisma.target.findFirst({
      where: { normalizedUrl },
    });

    if (!target) {
      target = await prisma.target.create({
        data: {
          url: targetUrl.trim(),
          normalizedUrl,
          hostname: hostname || "",
          scheme: scheme || "https",
        },
      });
    }

    // 3. Create Scan record
    const scan = await prisma.scan.create({
      data: {
        targetId: target.id,
        status: "QUEUED",
        scanProfile,
        environment,
      },
    });

    // 4. Trigger Python FastAPI scanner background job
    const allowPrivate = process.env.SECORA_ALLOW_PRIVATE_TARGETS === "true";
    await triggerScannerStart({
      scanId: scan.id,
      targetUrl: normalizedUrl,
      scanProfile,
      environment,
      allowPrivate,
    });

    return NextResponse.json(
      {
        scanId: scan.id,
        status: scan.status,
        targetUrl: normalizedUrl,
        message: "Scan created and enqueued successfully.",
      },
      { status: 201 }
    );
  } catch (error: any) {
    console.error("Failed to create scan:", error);
    return NextResponse.json(
      { error: error.message || "Internal server error occurred while initiating scan." },
      { status: 500 }
    );
  }
}

export async function GET(req: NextRequest) {
  try {
    const scans = await prisma.scan.findMany({
      include: {
        target: true,
        _count: {
          select: {
            checkResults: true,
            findings: true,
          },
        },
      },
      orderBy: { createdAt: "desc" },
      take: 50,
    });

    return NextResponse.json({ scans });
  } catch (error: any) {
    console.error("Failed to list scans:", error);
    return NextResponse.json(
      { error: "Internal server error retrieving scans." },
      { status: 500 }
    );
  }
}
