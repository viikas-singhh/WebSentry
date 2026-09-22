import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

export async function GET(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params;
    const { searchParams } = new URL(req.url);

    const severity = searchParams.get("severity");
    const confidence = searchParams.get("confidence");
    const category = searchParams.get("category");
    const status = searchParams.get("status");
    const search = searchParams.get("search");

    const whereClause: any = { scanId: id };

    if (severity && severity !== "ALL") whereClause.severity = severity.toUpperCase();
    if (confidence && confidence !== "ALL") whereClause.confidence = confidence.toUpperCase();
    if (category && category !== "ALL") whereClause.category = category;
    if (status && status !== "ALL") whereClause.status = status.toUpperCase();

    if (search) {
      whereClause.OR = [
        { title: { contains: search } },
        { affectedUrl: { contains: search } },
        { description: { contains: search } },
      ];
    }

    const findings = await prisma.finding.findMany({
      where: whereClause,
      orderBy: [
        { severity: "desc" },
        { createdAt: "asc" },
      ],
    });

    return NextResponse.json({ findings });
  } catch (error: any) {
    console.error("Error retrieving findings:", error);
    return NextResponse.json(
      { error: "Failed to retrieve findings." },
      { status: 500 }
    );
  }
}
